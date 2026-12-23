<#PSScriptInfo
.VERSION        1.0.0
.GUID       feedbeef-beef-4dad-beef-000000000111
.AUTHOR     @MrTbone_se (T-bone Granheden)
.COPYRIGHT  (c) 2026 T-bone Granheden. MIT License - free to use with attribution.
.TAGS       Intune Graph PrimaryUser DeviceManagement MicrosoftGraph Azure
.LICENSEURI https://opensource.org/licenses/MIT
.PROJECTURI https://github.com/Mr-Tbone/Intune
.RELEASENOTES
    1.0.0 2026-10-20 - Initial Version (Based on set-intuneprimaryusers.ps1)
    #>

<#
.SYNOPSIS
    Script for Intune to set Primary User on Device for enterprise environments using loganalytics.

.DESCRIPTION
    Script uses only the Microsoft.Graph.Authentication module.
    Gets Entra Sign-in logs from loganalytics (Rest API) or audit logs (Microsoft Graph)
    Uses Log Analytics when LogAnalyticsWorkspaceId has a value; otherwise uses Microsoft Graph.
    Uses KQL för loganalytics and requires read access, or Microsoft Graph for audit logs and requires AuditLog.Read.All
    Sets the primary user to either the most frequent or most recent eligible sign-in user in the configured time period.
    UserCandidateSelection MostFrequentSignIn (default) applies the minimum-count and confidence thresholds; MostRecentSignIn selects the newest eligible sign-in and ignores those thresholds.
    Reports use Status-Reason categories and a Device, Run, Group or Test scope. Details are single-line and limited to 150 characters.
    Device totals count unique Intune IDs; run, group and test entries are summarized separately. CSV and JSON include Scope and DeviceId.
    Detailed output batches up to 400 formatted lines, capped at 64 KiB in both UTF-8 and UTF-16 per output record. Portal display limits still apply; use CSV/JSON or full job stream records for complete results.
    Skipped-UserFilter and Skipped-GroupFilter identify user and device-group filtering. Candidate UPN/ID failures and assignment set/clear/missing-response failures have separate actions.
    User-filter rejection details include sign-in counts. Production assignment success means Graph accepted the request, not that a read-back verified the assignment.
    Correct-PrimaryUser means the assigned user matches the candidate; Correct-NoPrimaryUser means a clear-group device is already unassigned; Correct-DeviceStateEmpty means a DeviceState variable is already empty.
    Failed-ReconciliationIncomplete covers retrieved devices left without a terminal result after an error; devices never retrieved or jobs forcibly stopped before finally runs cannot be reported.
    Trims user principal names and removes a leading compact GUID only when it matches the user's Entra object ID. User IDs remain unchanged.
    Can save DeviceState in 16 Azure Automation variables. Without it, modes that allow missing state still run but cannot remember results between jobs.
    Run modes (production and previews honor DevicesToProcessGracePeriod; DeviceFilterKeepUsers  protects regular devices; clear groups lose existing users even during grace) : 
    ReadOnlyProdInitial - Previews ProdInitial from empty DeviceState; no writes.
    ReadOnlyProdNew     - Previews ProdNew; uses DeviceState if available to skip processed devices, otherwise processes them; no writes.
    ReadOnlyProdAll     - Previews ProdAll; uses DeviceState if available for manual-change protection; no writes.(Default)
    ReadOnlyDrift       - Reports differences from saved primary users; requires DeviceState.
    TestAccess          - Checks Graph, enabled Log Analytics and DeviceState access; the DeviceState check needs available variables and restores its temporary record.
    TestSingleDevice    - Reapplies the first eligible Windows device's current user; DeviceState is optional and tested if available.
    TestAllRunModes     - Development/test tenant only; runs modes in sequence, including production writes; FixCreateDeviceState may create missing variables and FixPurgeDeviceState runs with -WhatIf.
    FixCreateDeviceState - Creates missing DeviceState variables; requires Azure Automation permissions and supports -WhatIf.
    FixPurgeDeviceState - Creates missing DeviceState variables and purges them; requires Azure Automation permissions and supports -WhatIf.
    FixCleanDeviceState - Removes DeviceState records for nonexistent Intune devices; requires DeviceState and supports -WhatIf.
    ProdInitial         - Purges DeviceState when available, then processes devices in scope; saves new state if available; ignores DevicesToProcessLockManual.
    ProdNew             - Skips processed devices when DeviceState is available, then processes the rest; saves state if available.
    ProdAll             - Processes all devices in scope; DevicesToProcessLockManual uses DeviceState when available, otherwise manual-change protection is unavailable.

.EXAMPLE
    .\Set-IntunePrimaryUsers.ps1
    Previews what ProdAll would do for Windows devices in scope. Nothing is changed.

.EXAMPLE
    .\Set-IntunePrimaryUsers.ps1 -ScriptRunMode ProdNew -DeviceFilterOS All -ReportDetailed $true -ReportToDisk $true
    Sets primary users for devices not marked Processed in DeviceState, when DeviceState is available, and saves a detailed report to disk.

.EXAMPLE
    .\Set-IntunePrimaryUsers.ps1 -ScriptRunMode ProdInitial -DeviceFilterOS Windows -UserCandidatesSignInsPeriod 7 -DeviceFilterTimespan 7
    Purges DeviceState, then evaluates active Windows devices using sign-ins and device activity from the last 7 days.

.EXAMPLE
    .\Set-IntunePrimaryUsers.ps1 -ScriptRunMode ProdAll -UserCandidateSelection MostRecentSignIn
    Sets each device's primary user to the user from its most recent eligible sign-in in the configured time period.

.EXAMPLE
    .\Set-IntunePrimaryUsers.ps1 -ScriptRunMode ProdAll -DeviceFilterClearUserGroups 'Shared computers', 'Kiosk devices' -DevicesToProcessLockManual $true -DevicesToProcessGracePeriod 3
    Reevaluates devices in scope, protects manual primary user changes, and removes primary users from devices in either group, including nested groups. The enrollment grace period does not apply to devices in a clear group.

.EXAMPLE
    .\Set-IntunePrimaryUsers.ps1 -ScriptRunMode TestSingleDevice -DeviceFilterIncludeNames 'PC-0042'
    Reapplies and verifies the current primary user of the first eligible Windows device matching the device-name filter. This test performs a real assignment write and, when DeviceState is available, temporarily writes and restores that device's record.

.NOTES
    Please feel free to use this, but make sure to credit @MrTbone_se as the original author

.LINK
    https://tbone.se
#>

#region ---------------------------------------------------[Set Script Requirements]-----------------------------------------------
#Requires -Modules Microsoft.Graph.Authentication
#Requires -Version 5.1
#endregion

#region ---------------------------------------------------[Modifiable Parameters and Defaults]------------------------------------
# Customizations
[CmdletBinding(SupportsShouldProcess)]
param(
    # ==========> Run Mode (Script Execution) <============================================================================
    # Production and preview modes honor DevicesToProcessGracePeriod; DeviceFilterKeepUsers  protects regular devices; clear groups lose existing users even during grace.
    # DevicesToProcessLockManual applies only to ProdAll and its preview.
    #
    # Preview (writes nothing):
    #   ReadOnlyProdInitial  - Previews ProdInitial from empty DeviceState; no writes.
    #   ReadOnlyProdNew - Previews ProdNew; uses DeviceState if available to skip processed devices, otherwise processes them; no writes.
    #   ReadOnlyProdAll - Previews ProdAll; uses DeviceState if available for manual-change protection; no writes. (Default)
    #   ReadOnlyDrift       - Reports differences from saved primary users; requires DeviceState.
    #
    # Test:
    #   TestAccess      - Checks Graph, enabled Log Analytics and DeviceState access; the DeviceState check needs available variables and restores its temporary record.
    #   TestSingleDevice    - Reapplies the first eligible Windows device's current user; DeviceState is optional and tested if available.
    #   TestAllRunModes - Development/test tenant only; runs modes in sequence, including production writes; FixCreateDeviceState may create missing variables and FixPurgeDeviceState runs with -WhatIf.
    #
    # Fix (use -WhatIf to preview):
    #   FixCreateDeviceState - Creates missing DeviceState variables; requires Azure Automation permissions and supports -WhatIf.
    #   FixPurgeDeviceState  - Creates missing DeviceState variables and purges them; requires Azure Automation permissions and supports -WhatIf.
    #   FixCleanDeviceState  - Removes DeviceState records for nonexistent Intune devices; requires DeviceState and supports -WhatIf.
    #
    # Production:
    #   ProdInitial     - Purges DeviceState when available, then processes devices in scope; saves new state if available; ignores DevicesToProcessLockManual.
    #   ProdNew         - Skips processed devices when DeviceState is available, then processes the rest; saves state if available.
    #   ProdAll         - Processes all devices in scope; DevicesToProcessLockManual uses DeviceState when available, otherwise manual-change protection is unavailable.

    [Parameter(Mandatory = $false, HelpMessage = "Run modes listed above. To keep a safe execution: Default is ReadOnlyProdAll")]
    [ValidateSet('ReadOnlyProdInitial', 'ReadOnlyProdNew', 'ReadOnlyProdAll', 'ReadOnlyDrift', 'TestAccess', 'TestSingleDevice', 'TestAllRunModes', 'FixCreateDeviceState', 'FixPurgeDeviceState', 'FixCleanDeviceState', 'ProdInitial', 'ProdNew', 'ProdAll')]
    [string]$ScriptRunMode                  = 'ReadOnlyProdAll',

    [Parameter(Mandatory = $false, HelpMessage = "Name of the script action for logging and reporting. Default is 'Set Intune Primary User'")]
    [string]$ScriptActionName               = "Set Intune Primary User",

    # ==========> Device Scope (Get-ManagedDevicesInScope) <===============================================================
    [Parameter(Mandatory = $false, HelpMessage = "Device operatingsystems to process ('All', 'Windows', 'Android', 'iOS', 'macOS'). Default is 'Windows'")]
    [ValidateSet('All', 'Windows', 'Android', 'iOS', 'macOS')]
    [string[]]$DeviceFilterOS               = @('Windows'),

    [Parameter(Mandatory = $false, HelpMessage = "Include only Intune-managed devices (true), or also include co-managed devices (false). Default is true.")]
    [bool]$DeviceFilterIntuneOnly           = $true,

    [Parameter(Mandatory = $false, HelpMessage = "Time period in days to retrieve active devices. Default is 30 days")]
    [ValidateRange(1, 365)]
    [int]$DeviceFilterTimespan              = 30,

    [Parameter(Mandatory = $false, HelpMessage = "Include device names matching any case-insensitive literal substring or regex. Default includes all devices.")]
    [string[]]$DeviceFilterIncludeNames     = @(),

    [Parameter(Mandatory = $false, HelpMessage = "Exclude device names matching any case-insensitive literal substring or regex. Default excludes none. Exclusions take precedence.")]
    [string[]]$DeviceFilterExcludeNames     = @(),

    [Parameter(Mandatory = $false, HelpMessage = "Include devices belonging to groups whose display names match any case-insensitive literal substring or regex. Default includes all devices.")]
    [string[]]$DeviceFilterIncludeGroups    = @(),

    [Parameter(Mandatory = $false, HelpMessage = "Exclude devices belonging to groups whose display names match any case-insensitive literal substring or regex. Default excludes none. Exclusions take precedence.")]
    [string[]]$DeviceFilterExcludeGroups    = @(),

    # ==========> Primary User Selection (Get-PrimaryUserCandidates) <=====================================================
    [Parameter(Mandatory = $false, HelpMessage = "Include candidate user UPNs matching any case-insensitive literal substring or regex. Default includes all.")]
    [string[]]$UserFilterIncludeUserNames   = @(),

    [Parameter(Mandatory = $false, HelpMessage = "Exclude candidate user UPNs matching any case-insensitive literal substring or regex. Default excludes none. Exclusions take precedence.")]
    [string[]]$UserFilterExcludeUserNames   = @(),

    [Parameter(Mandatory = $false, HelpMessage = "Time period in days to retrieve user sign-in activity logs. Default is 30 days")]
    [ValidateRange(1, 90)]
    [int]$UserCandidatesSignInsPeriod       = 30,

    [Parameter(Mandatory = $false, HelpMessage = "Select the most frequent or most recent eligible sign-in as the primary user candidate. Default is MostFrequentSignIn")]
    [ValidateSet('MostFrequentSignIn', 'MostRecentSignIn')]
    [string]$UserCandidateSelection          = 'MostFrequentSignIn',

    [Parameter(Mandatory = $false, HelpMessage = "MostFrequentSignIn only: minimum number of sign-ins required for a primary user candidate. Default is 5")]
    [ValidateRange(1, 1000)]
    [int]$UserCandidateMinSignInCount       = 5,

    [Parameter(Mandatory = $false, HelpMessage = "MostFrequentSignIn only: minimum confidence percentage (share of the device's sign-ins) required for a primary user candidate. Default is 50")]
    [ValidateRange(1, 100)]
    [int]$UserCandidateSignInThreshold      = 50,

    # ==========> Primary User Protection (Select-DevicesToProcess and Set-PrimaryUsers) <====================================
    [Parameter(Mandatory = $false, HelpMessage = "Days after enrollment during which a device keeps its assigned primary user. Uses the Intune enrollment or first seen date. 0 disables the grace period. Default is 0")]
    [ValidateRange(0, 30)]
    [int]$DevicesToProcessGracePeriod       = 0,

    [Parameter(Mandatory = $false, HelpMessage = "ProdAll only: when the primary user of a device was changed manually after the script set it, keep that user and lock the DeviceState record so it is never changed back (true), or correct it like any other device (false). Default is false")]
    [bool]$DevicesToProcessLockManual       = $false,

    [Parameter(Mandatory = $false, HelpMessage = "Do not change devices whose current primary user UPN matches any case-insensitive literal substring or regex. Default protects no accounts.")]
    [string[]]$DeviceFilterKeepUsers        = @(),

    [Parameter(Mandatory = $false, HelpMessage = "Entra groups (object IDs or exact display names) of devices that must never have a primary user, e.g. shared devices. Nested groups are included. The Prod modes assign no user to them and remove an existing one, the ReadOnlyProd modes show it as WhatIf. Empty turns the feature off. Default is empty")]
    [string[]]$DeviceFilterClearUserGroups  = @(),

    # ==========> Log Analytics Lookup (Get-LogAnalyticsConnection and Invoke-LogAnalyticsQueryRest) <=====================
    [Parameter(Mandatory = $false, HelpMessage = "Log Analytics Workspace ID (the Workspace ID GUID on the workspace overview page, also called CustomerId). Set a value to use Log Analytics for sign-in logs, or leave empty to use Microsoft Graph. Falls back to Microsoft Graph when Log Analytics cannot be reached or has no sign-ins for an operating system. Default is set in this script, edit it for your tenant")]
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]
    [string]$LogAnalyticsWorkspaceId        = "",

    [Parameter(Mandatory = $false, HelpMessage = "Use the Log Analytics search endpoint for the non-interactive sign-in table, required when it is on the Basic or Auxiliary plan (Warning: billed per GB scanned, expensive!). Default is false")]
    [bool]$LogAnalyticsUseSearchApi         = $false,

    [Parameter(Mandatory = $false, HelpMessage = "Show a summary of the sign-ins retrieved from Log Analytics for each operating system. Default is true")]
    [bool]$LogAnalyticsShowSummary          = $true,

    # ==========> DeviceState Automation Account (Invoke-DeviceState) Leave blank to find it from the running job <===
    [Parameter(Mandatory = $false, HelpMessage = "FixCreateDeviceState and FixPurgeDeviceState: subscription ID of the Automation account where missing DeviceState variables are created. Empty finds the account from the running job. Default is empty")]
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string]$DeviceStateAASubID             = "",

    [Parameter(Mandatory = $false, HelpMessage = "FixCreateDeviceState and FixPurgeDeviceState: resource group name of the Automation account where missing DeviceState variables are created. Empty finds the account from the running job. Default is empty")]
    [ValidatePattern('^$|^[-\w\.\(\)]{1,90}$')]
    [string]$DeviceStateAARG                = "",

    [Parameter(Mandatory = $false, HelpMessage = "FixCreateDeviceState and FixPurgeDeviceState: name of the Automation account where missing DeviceState variables are created. Empty finds the account from the running job. Default is empty")]
    [ValidatePattern('^$|^[A-Za-z][A-Za-z0-9-]{4,48}[A-Za-z0-9]$')]
    [string]$DeviceStateAAName              = "",

    # ==========> Authentication (Invoke-ConnectMgGraph) Leave blank if use Interactive or Managed Identity <==============
    [Parameter(Mandatory = $false, HelpMessage = "Entra ID Tenant ID (directory ID) (required for Client Secret or Certificate authentication, optional for interactive sign-in to select the tenant). Default is none")]
    [ValidateNotNullOrEmpty()]
    [string]$AuthTenantId                   = "",

    [Parameter(Mandatory = $false, HelpMessage = "Entra ID Application ID (ClientID) (required for Client Secret or Certificate authentication). Default is none")]
    [ValidateNotNullOrEmpty()]
    [string]$AuthClientId                   = "",

    [Parameter(Mandatory = $false, HelpMessage = "Client Secret as SecureString or string for app-only authentication (require also ClientId and TenantId). Default is none")]
    [ValidateNotNull()]
    [Object]$AuthClientSecret               = $null,

    [Parameter(Mandatory = $false, HelpMessage = "Certificate thumbprint for certificate-based authentication (if certificate is stored in CurrentUser or LocalMachine store). Default is none")]
    [ValidateNotNullOrEmpty()]
    [string]$AuthCertThumbprint             = "",

    [Parameter(Mandatory = $false, HelpMessage = "Certificate subject name for certificate-based authentication (if certificate is stored in CurrentUser or LocalMachine store). Default is none")]
    [ValidateNotNullOrEmpty()]
    [string]$AuthCertName                   = "",

    [Parameter(Mandatory = $false, HelpMessage = "File path to certificate (.pfx or .cer) for certificate-based authentication (if certificate is stored as a file). Default is none")]
    [ValidateNotNullOrEmpty()]
    [string]$AuthCertPath                   = "",

    [Parameter(Mandatory = $false, HelpMessage = "Password for certificate file as SecureString (required if certificate is stored as a file and password-protected). Default is none")]
    [SecureString]$AuthCertPassword         = $null,

    [Parameter(Mandatory = $false, HelpMessage = "Use device code flow for interactive sign-in (for headless/remote sessions or when the WAM broker is unavailable). Default is false")]
    [bool]$AuthUseDeviceCode                = $false,

    [Parameter(Mandatory = $false, HelpMessage = "Context persistence scope. 'Process' isolates the connection to the current process (recommended for automation/parallel runs). Default is CurrentUser")]
    [ValidateSet('Process', 'CurrentUser')]
    [string]$AuthContextScope               = 'CurrentUser',

    [Parameter(Mandatory = $false, HelpMessage = "Microsoft Graph national cloud environment (Global, USGov, USGovDoD, China, Germany). Default is Global")]
    [ValidateSet('Global', 'USGov', 'USGovDoD', 'China', 'Germany')]
    [string]$AuthEnvironment                = 'Global',

    # ==========> Logging (Invoke-TboneLog) <==============================================================================
    [Parameter(Mandatory = $false, HelpMessage = 'Name of Log, to set name for Eventlog and Filelog. Default is ScriptActionName')]
    [string]$LogName                        = "",

    [Parameter(Mandatory = $false, HelpMessage = 'Show output in console during execution. Default is true')]
    [bool]$LogToGUI                         = $true,

    [Parameter(Mandatory = $false, HelpMessage = 'Write complete log array to Windows Event when script ends. Default is false')]
    [bool]$LogToEventlog                    = $false,

    [Parameter(Mandatory = $false, HelpMessage = 'EventLog IDs as hashtable: Info: 11001, Warn: 11002, Error: 11003. Default is Info: 11001, Warn: 11002, Error: 11003')]
    [hashtable]$LogEventIds                 = @{Info = 11001; Warn = 11002; Error = 11003 },

    [Parameter(Mandatory = $false, HelpMessage = 'Return complete log array as Host output when script ends (Good for Intune Remediations). Default is false')]
    [bool]$LogToHost                        = $false,

    [Parameter(Mandatory = $false, HelpMessage = 'Write complete log array to Disk when script ends. Default is false')]
    [bool]$LogToDisk                        = $false,

    [Parameter(Mandatory = $false, HelpMessage = 'Path where Disk logs are saved (if LogToDisk is enabled). Default is the TEMP directory')]
    [string]$LogToDiskPath                  = "$env:TEMP",

    [Parameter(Mandatory = $false, HelpMessage = "Enable verbose logging. Default is false")]
    [bool]$LogVerboseEnabled                = $false,

    # ==========> Reporting (Invoke-ScriptReport) <========================================================================
    [Parameter(Mandatory = $false, HelpMessage = "Title of the report. Default is ScriptActionName")]
    [string]$ReportTitle                    = "",

    [Parameter(Mandatory = $false, HelpMessage = "Return report with statistics on how many changed objects. Default is true")]
    [bool]$ReportEnabled                    = $true,

    [Parameter(Mandatory = $false, HelpMessage = "Include detailed device changes in the report. Default is false")]
    [bool]$ReportDetailed                   = $false,

    [Parameter(Mandatory = $false, HelpMessage = "Save report to disk. Default is false")]
    [bool]$ReportToDisk                     = $false,

    [Parameter(Mandatory = $false, HelpMessage = "Path where to save the report. Default is TEMP directory for Azure Automation compatibility")]
    [string]$ReportToDiskPath               = "$env:TEMP",

    [Parameter(Mandatory = $false, HelpMessage = "Format used for the saved report (CSV or JSON). Default is CSV")]
    [ValidateSet('CSV', 'JSON')]
    [string]$ReportFormat                   = 'CSV',

    # ==========> Throttling and Retry (Invoke-MgGraphRequestSingle, Invoke-MgGraphRequestBatch and Invoke-LogAnalyticsQueryRest) <=====
    [Parameter(Mandatory = $false, HelpMessage = "Chunk size in days for the Graph sign-in requests. A chunk with too many sign-ins for one request is split automatically. Default is 1")]
    [ValidateRange(1, 90)]
    [int]$GraphChunkDays                    = 1,

    [Parameter(Mandatory = $false, HelpMessage = "Chunk size in days for the Log Analytics sign-in requests. Keep each chunk manageable to avoid large queries. Default is 7")]
    [ValidateRange(0, 365)]
    [int]$LogAnalyticsChunkDays             = 7,

    [Parameter(Mandatory = $false, HelpMessage = "Maximum seconds to wait for the response of one Log Analytics request. Default is 600")]
    [ValidateRange(10, 3600)]
    [int]$LogAnalyticsTimeoutSec            = 600,

    [Parameter(Mandatory = $false, HelpMessage = "Wait time in milliseconds before a throttled or temporarily failed Microsoft Graph or Log Analytics request is retried, doubled for every attempt (Retry-After is used when it is longer). Default is 1000")]
    [ValidateRange(100, 5000)]
    [int]$AnalyticsAndGraphWaitTime         = 1000,

    [Parameter(Mandatory = $false, HelpMessage = "Maximum number of retry attempts for Microsoft Graph and Log Analytics requests that are throttled or fail with a temporary error. Default is 3")]
    [ValidateRange(1, 10)]
    [int]$AnalyticsAndGraphMaxRetry         = 3,

    [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for throttled or temporarily failed primary-user assignment requests. Default is 10")]
    [ValidateRange(1, 10)]
    [int]$PrimaryUserGraphMaxRetry         = 10,

    [Parameter(Mandatory = $false, HelpMessage = "Minimum milliseconds between primary-user Graph batch requests. Default is 5000")]
    [ValidateRange(0, 60000)]
    [int]$PrimaryUserGraphBatchIntervalMilliseconds = 5000
)
#endregion

#region ---------------------------------------------------[Modifiable Variables and defaults]------------------------------------
# ==========> SignIn Logs (LogAnalytics and Graph) <===================================================================
# Application IDs for the search of sign-in logs on different OS
[string]$AppId_Android                                                                  = '9ba1a5c7-f17a-4de9-a1f1-6178c8d51223'  # Microsoft Intune Company Portal
[string]$AppId_iOS                                                                      = 'e8be65d6-d430-4289-a665-51bf2a194bda'  # Microsoft 365 App Catalog Services
[string]$AppId_macOS                                                                    = '29d9ed98-a469-4536-ade2-f981bc1d605e'  # Microsoft Authentication Broker
[string]$AppId_Windows                                                                  = '38aa3b87-a06d-4817-b275-7a316988d93b'  # Windows Sign In
[string]$AppId_Windows_Fallback                                                         = 'fc0f3af4-6835-4174-b806-f7db311fd2f3'  # Microsoft Intune Windows Agent. Fallback if no Windows Sign In logs are found
# Log Analytics tables with the sign-in logs (Invoke-LogAnalyticsQueryRest). The interactive table is used for Windows, the non-interactive table for the other operating systems
[string]$LogAnalyticsInteractiveTable                                                   = 'SigninLogs'
[string]$LogAnalyticsNonInteractiveTable                                                = 'AADNonInteractiveUserSignInLogs'
# KQL that counts the sign-ins per device and user in Log Analytics
[string]$LogAnalyticsSignInKql                                                          = @'
<Table>
| where ResultType == "0" and AppId == "<AppId>"
| extend DeviceDetail = parse_json(DeviceDetail)
| where tolower(tostring(DeviceDetail.isManaged)) == "true" and tostring(DeviceDetail.operatingSystem) startswith "<OperatingSystem>"
| extend EntraDeviceId = tolower(tostring(DeviceDetail.deviceId)), UserKey = iff(isnotempty(UserId), tolower(UserId), tolower(UserPrincipalName))
| where isnotempty(EntraDeviceId) and isnotempty(UserKey)
| summarize signInCount = count(), arg_max(TimeGenerated, UserPrincipalName, UserId) by EntraDeviceId, UserKey
| project userPrincipalName = UserPrincipalName, userId = UserId, createdDateTime = TimeGenerated, deviceDetail = bag_pack("deviceId", EntraDeviceId), signInCount
'@

# ==========> DeviceState (Invoke-DeviceState) <=======================================================================
# Name prefix of the 16 DeviceState Automation Variables, the hex digit 0-f is appended (DeviceState_0..f)
[string]$DeviceStateVariablePrefix                  = 'DeviceState_'

# ==========> Authentication (Invoke-ConnectMgGraph) <=================================================================
[System.Collections.ArrayList]$AuthRequiredScopes                                       = @(  # Required Graph API permission scopes used in function Invoke-ConnectMgGraph
    "DeviceManagementManagedDevices.ReadWrite.All", # Read/write Intune device to set Primary Users
    "AuditLog.Read.All",                            # Read sign-in logs from Graph API
    "User.Read.All",                                # Read user information
    "GroupMember.Read.All",                         # Read group members
    "Device.Read.All"                               # Read the Entra device ID of device group members
)
#endregion

#region ---------------------------------------------------[Set global script settings]--------------------------------------------
# Exit if running as a managed identity in PowerShell 7.2 due to bugs connecting to MgGraph https://github.com/microsoftgraph/msgraph-sdk-powershell/issues/3151
if ($env:IDENTITY_ENDPOINT -and $env:IDENTITY_HEADER -and $PSVersionTable.PSVersion -eq [version]"7.2.0") {
    Write-Error "This script cannot run as a managed identity in PowerShell 7.2. Please use a different version of PowerShell."
    exit 1
}
# set strict mode to latest version
Set-StrictMode -Version Latest

# Save original preference states at script scope for restoration in finally block
[System.Management.Automation.ActionPreference]$script:OriginalErrorActionPreference    = $ErrorActionPreference
[System.Management.Automation.ActionPreference]$script:OriginalVerbosePreference        = $VerbosePreference
[bool]$script:OriginalWhatIfPreference                                                  = $WhatIfPreference

# ErrorActionPreference is set to 'Continue', so the Invoke-TboneLog will proxy Write-Error instead of exiting the script.
$ErrorActionPreference                                                                  = 'Continue'

# Set verbose- and whatif- preference based on parameter instead of hardcoded values
if ($LogVerboseEnabled) {$VerbosePreference = 'Continue'} else                        {$VerbosePreference = 'SilentlyContinue'}
if ($ScriptRunMode -in 'ReadOnlyProdInitial', 'ReadOnlyProdNew', 'ReadOnlyProdAll') { $WhatIfPreference = $true }
#endregion

#region ---------------------------------------------------[Import Modules and Extensions]-----------------------------------------
# This script needs only Microsoft.Graph.Authentication. Warn if AZ accounts is loaded in the same session, they will conflict. Restart of the script in a clean session may be required to avoid conflicts.
if (-not (Get-Module    -Name   'Microsoft.Graph.Authentication')) {
    if (Get-Module      -Name   'Az.Accounts') { Write-Warning "Az.Accounts is already loaded in this PowerShell session. If Microsoft Graph sign-in fails with an Azure.Core/Azure.Identity error, run the script in a new session (e.g. 'pwsh -NoProfile -File <script>')." }
    try   { Import-Module 'Microsoft.Graph.Authentication' -ErrorAction Stop -Verbose:$false 4>$null }
    catch { throw "Microsoft.Graph.Authentication could not be loaded. Install it with 'Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'. Details: $($_.Exception.Message)" }
}
Write-Verbose "Using Microsoft.Graph.Authentication v$((Get-Module -Name 'Microsoft.Graph.Authentication').Version)"
#endregion

#region ---------------------------------------------------[Static and Runtime Variables]-----------------------------------------
# ==========> Logging (Invoke-TboneLog) <==============================================================================
if([string]::IsNullOrWhiteSpace($LogName)) {[string]$LogName = $ScriptActionName}       # Logname defaults to script action name
# ==========> Run mode (Script Execution) <============================================================================
# The ReadOnly modes show the result of the Prod modes: they follow the same policy with WhatIf, so nothing is written
[string]$EffectiveRunMode = switch ($ScriptRunMode) {
    'ReadOnlyProdInitial'   { 'ProdInitial' }
    'ReadOnlyProdNew'       { 'ProdNew' }
    'ReadOnlyProdAll'       { 'ProdAll' }
    default                 { $ScriptRunMode }
}
# FixCreateDeviceState, FixPurgeDeviceState and ReadOnlyProdInitial must not read DeviceState first: malformed or partial content is a reason to purge, and reading it would fail the run.
# ProdInitial, ProdNew and ProdAll will use the DeviceState if available
[bool]$UseDeviceState                   = $ScriptRunMode -notin 'FixCreateDeviceState', 'FixPurgeDeviceState', 'ReadOnlyProdInitial'
[bool]$PersistDeviceState               = ($ScriptRunMode -in 'ProdInitial', 'ProdNew', 'ProdAll') -and -not $WhatIfPreference
[hashtable]$DeviceStateStore            = $null # Initialize empty hashtable for storing DeviceState data
# Create state before TestAccess; preview each production mode before its write-enabled counterpart.
[string[]]$TestAllRunModesOrder         = @(
    'FixCreateDeviceState', 'TestAccess',
    'ReadOnlyProdInitial', 'ProdInitial',
    'ReadOnlyProdNew', 'ProdNew',
    'ReadOnlyProdAll', 'ProdAll',
    'ReadOnlyDrift', 'TestSingleDevice',
    'FixCleanDeviceState', 'FixPurgeDeviceState'
)
[string[]]$TestAllRunModesToRunWhatIf   = @('FixPurgeDeviceState') # Preserve state created by the production-mode tests
# ==========> Microsoft Graph endpoint (Invoke-MgGraphRequestSingle, Invoke-MgGraphRequestBatch and Invoke-MgGraphRequestStrict) <==
[hashtable]$GraphBaseUriByEnvironment                                                   = @{                                                # Graph host of each national cloud in -AuthEnvironment
    Global      = 'https://graph.microsoft.com'
    USGov       = 'https://graph.microsoft.us'
    USGovDoD    = 'https://dod-graph.microsoft.us'
    China       = 'https://microsoftgraph.chinacloudapi.cn'
    Germany     = 'https://graph.microsoft.de'
}
[string]$GraphBaseUri                                                                   = $GraphBaseUriByEnvironment[$AuthEnvironment]
# ==========> Azure Resource Manager endpoint (Invoke-DeviceState) <=============================================
[hashtable]$ArmBaseUriByEnvironment                                                     = @{                                                    # Azure Resource Manager host of each national cloud in -AuthEnvironment
    Global      = 'https://management.azure.com'
    USGov       = 'https://management.usgovcloudapi.net'
    USGovDoD    = 'https://management.usgovcloudapi.net'
    China       = 'https://management.chinacloudapi.cn'
    Germany     = 'https://management.microsoftazure.de'
}
[string]$ArmBaseUri                                                                     = $ArmBaseUriByEnvironment[$AuthEnvironment]
# ==========> Memory-lean data containers (Get-ManagedDevicesInScope)<=================================================
class IntuneDeviceLite {
    [string]$id
    [string]$deviceName
    [string]$operatingSystem
    [string]$azureADDeviceId
    [string]$userId
    [string]$userPrincipalName
    [datetime]$enrolledUtc
    [bool]$inClearGroup
}
# ==========> Memory-lean data containers (Get-PrimaryUserCandidates)<=================================================
class PrimaryUserCandidateLite {
    [string]$PrimaryUserCandidate
    [string]$UserId
    [int]$SignInCount
    [int]$DeviceSignIns
}
# ==========> Memory-lean data containers (Get-PrimaryUserCandidates)<=================================================
class SignInUserTally {
    [int]$Count
    [datetime]$LastSeen
    [string]$UserPrincipalName
    [string]$UserId
}
# ==========> Memory-lean data containers (Invoke-ScriptReport)<=======================================================
class ScriptReportEntry {
    [string]$Scope
    [string]$DeviceId
    [string]$Target
    [string]$OldValue
    [string]$NewValue
    [string]$Action
    [string]$Details
}
# ==========> Reporting (Invoke-ScriptReport) <========================================================================
if([string]::IsNullOrWhiteSpace($ReportTitle)) {[string]$ReportTitle = $ScriptActionName}   # Report title defaults to script action name
[datetime]$ReportStartTime                                                              = ([DateTime]::Now)                                         # Script start time for reporting
[hashtable]$ReportResults                                                               = @{}                                                           # Initialize empty hashtable for report results
[hashtable]$PendingReportDevices                                                        = @{}
[hashtable]$CandidateOutcomes                                                           = @{}
[scriptblock]$AddReport                                                                 = {
    param($Target, $OldValue, $NewValue, $Action, $Details, $StateDeviceId, $StateUserId, $ReportDeviceId,
        [ValidateSet('Device', 'Run', 'Group', 'Test')][string]$Scope = 'Device')
    if ($Action -cnotmatch '^(Correct|Failed|Skipped|Success|whatif|Warning)-[A-Z][A-Za-z0-9]+$') { throw "Invalid report category '$Action'." }
    [string]$ReportDetails = ([string]$Details -replace '\s+', ' ').Trim()
    if ($ReportDetails.Length -gt 150) {
        Write-Verbose "Full report details for $Action on ${Target}: $ReportDetails"
        $ReportDetails = $ReportDetails.Substring(0, 147) + '...'
    }
    [string]$TrackedId = if ($ReportDeviceId) { $ReportDeviceId } else { $StateDeviceId }
    if (-not $ReportResults.ContainsKey($Action)) { $ReportResults[$Action] = [System.Collections.ArrayList]::new() }
    $null   = $ReportResults[$Action].Add([ScriptReportEntry]@{Scope = $Scope; DeviceId = $TrackedId; Target = $Target; OldValue = $OldValue; NewValue = $NewValue; Action = $Action; Details = $ReportDetails })
    if ($Scope -eq 'Device' -and $TrackedId) { $PendingReportDevices.Remove($TrackedId) }
    # Persist device state if required and applicable, saves the current state of the device in Azure Automation Variables
    if ($Scope -eq 'Device' -and $PersistDeviceState -and $StateDeviceId -and $Action -notlike 'whatif-*' -and $Action -ne 'Skipped-DeviceStateCompleted') { Invoke-DeviceState -DeviceStateAction Set -DeviceStateStore $DeviceStateStore -DeviceStateDeviceId $StateDeviceId -DeviceStateStatus $Action -DeviceStateUserId $StateUserId }
}
# ==========> Sign-in Data Collection Time Range <=======================================================================
[datetime]$SignInsEndTime   = [datetime]::UtcNow
$SignInsEndTime             = $SignInsEndTime.AddTicks(-($SignInsEndTime.Ticks % [timespan]::TicksPerSecond))
[datetime]$SignInsStartTime = $SignInsEndTime.AddDays(-$UserCandidatesSignInsPeriod)
# ==========> Shared parameter sets (splatted in Script Execution) <====================================================
[hashtable]$GraphRequestParams                              = @{# Graph host and throttling retry settings for every Graph call
    GraphBaseUri    = $GraphBaseUri
    GraphMaxRetry   = $AnalyticsAndGraphMaxRetry
    GraphWaitTime   = $AnalyticsAndGraphWaitTime
}
[hashtable]$LogAnalyticsWorkspaceParams                     = @{# Workspace that TestAccess uses
    DiagLogAnalyticsWorkspaceId = $LogAnalyticsWorkspaceId
}
[hashtable]$AutomationAccountParams                         = @{# Automation account where Invoke-DeviceState creates the missing DeviceState variables
    DeviceStateAASubID  = $DeviceStateAASubID
    DeviceStateAARG     = $DeviceStateAARG
    DeviceStateAAName   = $DeviceStateAAName
}
# ==========> Shared Authentication Parameters <=========================================================================
# Reused for Microsoft Graph, Azure Resource Manager and Log Analytics authentication.
[hashtable]$SharedAuthParams                                                            = @{}
if (-not [string]::IsNullOrWhiteSpace($AuthTenantId))       { $SharedAuthParams['AuthTenantId']         = $AuthTenantId }
if (-not [string]::IsNullOrWhiteSpace($AuthClientId))       { $SharedAuthParams['AuthClientId']         = $AuthClientId }
if (-not [string]::IsNullOrWhiteSpace($AuthCertThumbprint)) { $SharedAuthParams['AuthCertThumbprint']   = $AuthCertThumbprint }
if (-not [string]::IsNullOrWhiteSpace($AuthCertName))       { $SharedAuthParams['AuthCertName']         = $AuthCertName }
if (-not [string]::IsNullOrWhiteSpace($AuthCertPath))       { $SharedAuthParams['AuthCertPath']         = $AuthCertPath }
if (-not [string]::IsNullOrWhiteSpace($AuthContextScope))   { $SharedAuthParams['AuthContextScope']     = $AuthContextScope }
if (-not [string]::IsNullOrWhiteSpace($AuthEnvironment))    { $SharedAuthParams['AuthEnvironment']      = $AuthEnvironment }
# The client secret may be a string or a SecureString, and the certificate password is a SecureString, so both are checked by length
if ($AuthClientSecret -and $AuthClientSecret.Length -gt 0)  { $SharedAuthParams['AuthClientSecret']     = $AuthClientSecret }
if ($AuthCertPassword -and $AuthCertPassword.Length -gt 0)  { $SharedAuthParams['AuthCertPassword']     = $AuthCertPassword }
if ($AuthUseDeviceCode)                                     { $SharedAuthParams['AuthUseDeviceCode']    = $true }
[hashtable]$AppIdByOsHash                                                               = @{                                        # Sign-in application ID per operating system rule (Get-PrimaryUserCandidates)
    Android             = $AppId_Android
    iOS                 = $AppId_iOS
    macOS               = $AppId_macOS
    Windows             = $AppId_Windows
    Windows_Fallback    = $AppId_Windows_Fallback
}
#endregion

#region ---------------------------------------------------[Functions]-------------------------------------------------------------
# ==========> Infrastructure: logging, Microsoft Graph connection and requests, reporting <============================
function Invoke-TboneLog {
    <#
.SYNOPSIS
    Unified tiny logger for PowerShell 5.1–7.5 and Azure Automation, overrides Write-* cmdlets and stores all messages in-memory
.DESCRIPTION
    A lightweight, cross-platform logging solution that intercepts all Write-Host, Write-Output, Write-Verbose,
    Write-Warning, and Write-Error calls. Stores messages in memory with timestamps and can optionally output to:
    -LogToGUI - Console (real-time during execution) -LogToDisk - Disk (log file at script completion) -LogToEventlog - Windows Event Log (Application log)
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.2.0

    Version History:
    1.0 - Initial version
    1.0.1 - Fixed event log source creation for first-time runs
    1.1.0 - Added parameter logName and logEventIds to customize event log source and file log name
    1.2.0 - Write-Verbose is skipped entirely (no buffering, no call-stack lookup) when VerbosePreference is SilentlyContinue
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, HelpMessage = "Start=Begin logging, Stop=End and output log array")]
        [ValidateSet('Start', 'Stop')]
        [string]$LogMode,

        [Parameter(Mandatory = $false, HelpMessage = "Name of Log, to set name for Eventlog and Filelog")]
        [string]$LogName        = "PowerShellScript",

        [Parameter(Mandatory = $false, HelpMessage = "Show output in console during execution")]
        [bool]$LogToGUI         = $true,

        [Parameter(Mandatory = $false, HelpMessage = "Write complete log array to Windows Eventlog when script ends")]
        [bool]$LogToEventlog    = $true,

        [Parameter(Mandatory = $false, HelpMessage = "EventLog IDs as hashtable: Info: 11001, Warn: 11002, Error: 11003")]
        [hashtable]$LogEventIds = @{Info = 11001; Warn = 11002; Error = 11003 },

        [Parameter(Mandatory = $false, HelpMessage = "Return complete log array as Host output when script ends (Good for Intune Remediations)")]
        [bool]$LogToHost        = $True,

        [Parameter(Mandatory = $false, HelpMessage = "Write complete log array to filelog on disk when script ends")]
        [bool]$LogToDisk        = $true,

        [Parameter(Mandatory = $false, HelpMessage = "Path where Disk logs are saved (if LogToDisk is enabled)")]
        [string]$LogPath        = "$env:TEMP"
    )
    # Auto-detect mode: if logger functions is already loaded in memory and no mode specified, assume Stop
    if (!$LogMode) { $LogMode = if (Get-Variable -Name _l -Scope Global -EA 0) { 'Stop' }else { 'Start' } }
    if (!$LogPath) { $LogPath = if ($global:_p) { $global:_p }elseif ($env:TEMP) { $env:TEMP }else { '/tmp' } }
    # Stop mode: Save logs and cleanup
    if ($LogMode -eq 'Stop') {
        if ((Get-Variable -Name _l -Scope Global -EA 0) -and (Test-Path function:\global:_Save)) { _Save; if ($global:_r) { , $global:_l.ToArray() } }
        Unregister-Event -SourceIdentifier PowerShell.Exiting -ea 0 -WhatIf:$false
        if (Test-Path function:\global:_Clean) { _Clean }
        return
    }
    # Start mode: Initialize logging and proxy all Write-* functions
    if ($LogMode -eq 'Start') {
        # Create helper functions and variables
        $global:_az = $env:AZUREPS_HOST_ENVIRONMENT -or $env:AUTOMATION_ASSET_ACCOUNTID # Detect Azure Automation environment
        $global:_l  = [Collections.Generic.List[string]]::new(); $global:_g = $LogToGUI; $global:_s = $Logname; $global:_n = "{0}-{1:yyyyMMdd-HHmmss}" -f $Logname, (Get-Date); $global:_p = $LogPath; $global:_d = $LogToDisk; $global:_e = $LogToEventlog; $global:_i = $LogEventIds; $global:_r = $LogToHost; $global:_w = ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT)
        if (!(Test-Path function:\global:_Time)) { function global:_Time { Get-Date -f 'yyyy-MM-dd,HH:mm:ss' } }
        if (!(Test-Path function:\global:_ID)) { function global:_ID { $c = (Get-PSCallStack)[2]; $n = if ($c.Command -and $c.Command -ne '<ScriptBlock>') { $c.Command }elseif ($c.FunctionName -and $c.FunctionName -ne '<ScriptBlock>') { $c.FunctionName }else { 'Main-Script' }; if ($n -like '*.ps1') { 'Main-Script' }else { $n } } }
        if (!(Test-Path function:\global:_Save)) { function global:_Save { try { if ($global:_d) { [IO.Directory]::CreateDirectory($global:_p) | Out-Null; [IO.File]::WriteAllLines((Join-Path $global:_p "$($global:_n).log"), $global:_l.ToArray()) }; if ($global:_e -and $global:_w) { $isAdmin = $false; try { $id = [Security.Principal.WindowsIdentity]::GetCurrent(); $isAdmin = ([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator) }catch {}; $la = $global:_l -join "`n"; $h = $la -match ',ERROR,'; $et = if ($h) { 'Error' }elseif ($la -match ',WARN,') { 'Warning' }else { 'Information' }; $eid = if ($h) { $global:_i.Error }elseif ($la -match ',WARN,') { $global:_i.Warn }else { $global:_i.Info }; $ok = $false; try { Write-EventLog -LogName Application -Source $global:_s -EventId $eid -EntryType $et -Message $la -EA Stop; $ok = $true }catch {}; if (-not $ok -and $isAdmin) { try { [Diagnostics.EventLog]::CreateEventSource($global:_s, 'Application') }catch {}; try { Write-EventLog -LogName Application -Source $global:_s -EventId $eid -EntryType $et -Message $la }catch {} } } }catch {} } }
        if (!(Test-Path function:\global:_Clean)) { function global:_Clean { $WhatIfPreference = $false; Remove-Item -Path function:\Write-Host, function:\Write-Output, function:\Write-Warning, function:\Write-Error, function:\Write-Verbose, function:\_Save, function:\_Clean, function:\_ID, function:\_Time -ea 0 -Force; Remove-Variable -Name _l, _g, _s, _n, _p, _d, _e, _i, _r, _w, _az -Scope Global -ea 0 } }
        # Register exit handler FIRST (before Write-* overrides)
        $null       = Register-EngineEvent -SourceIdentifier PowerShell.Exiting -Action { if ($global:_l) { try { _Save }catch {} }; if (Test-Path function:\_Clean) { _Clean } } -MaxTriggerCount 1
        # Create Write-* proxy functions (skip in Azure Automation)
        function Script:Write-Host { $m = "$args"; $c = (Get-PSCallStack)[1]; $r = "Row$($c.ScriptLineNumber)"; $e = "$(_Time),INFO,$r,$(_ID),$m"; $global:_l.Add($e); if ($global:_g) { if ($global:_az) { Microsoft.PowerShell.Utility\Write-Output $m }else { Microsoft.PowerShell.Utility\Write-Host $e -ForegroundColor Green } } }
        function Script:Write-Output { $m = "$args"; $c = (Get-PSCallStack)[1]; $r = "Row$($c.ScriptLineNumber)"; $e = "$(_Time),OUTPUT,$r,$(_ID),$m"; $global:_l.Add($e); if ($global:_g) { if ($global:_az) { Microsoft.PowerShell.Utility\Write-Output $m }else { Microsoft.PowerShell.Utility\Write-Host $e -ForegroundColor Green } } }
        function Script:Write-Verbose { if ($VerbosePreference -eq 'SilentlyContinue') { return }; $m = "$args"; $c = (Get-PSCallStack)[1]; $r = "Row$($c.ScriptLineNumber)"; $e = "$(_Time),VERBOSE,$r,$(_ID),$m"; $global:_l.Add($e); if ($global:_g) { if ($global:_az) { Microsoft.PowerShell.Utility\Write-Verbose $m }else { Microsoft.PowerShell.Utility\Write-Host $e -ForegroundColor cyan } } }
        function Script:Write-Warning { $m = "$args"; $c = (Get-PSCallStack)[1]; $r = "Row$($c.ScriptLineNumber)"; $e = "$(_Time),WARN,$r,$(_ID),$m"; $global:_l.Add($e); if ($global:_g) { if ($global:_az) { Microsoft.PowerShell.Utility\Write-Warning $m }else { Microsoft.PowerShell.Utility\Write-Host $e -ForegroundColor Yellow } }; if ($WarningPreference -eq 'Stop') { _Save; _Clean; exit } }
        function Script:Write-Error { $m = "$args"; $c = (Get-PSCallStack)[1]; $r = "Row$($c.ScriptLineNumber)"; $e = "$(_Time),ERROR,$r,$(_ID),$m"; $global:_l.Add($e); if ($global:_g) { if ($global:_az) { Microsoft.PowerShell.Utility\Write-Error $m }else { Microsoft.PowerShell.Utility\Write-Host $e -ForegroundColor Red } }; if ($ErrorActionPreference -eq 'Stop') { _Save; _Clean; exit } }
    }
}
function Invoke-ConnectMgGraph {
<#
.SYNOPSIS
    Connects to Microsoft Graph API with multiple authentication methods.
.DESCRIPTION
    Supports Managed Identity, Interactive, Client Secret, and Certificate authentication...
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 3.1

    Version History:
    1.0 - Initial version
    2.0 - 2026-01-09 - Changed parameter names and fixed minor bugs on certificate authentication
    2.1 - 2026-02-24 - Fixed ClientSecret authentication PSCredential creation
    2.2 - 2026-03-01 - Fix to support both secure and non secure secret string using object type
    3.0 - 2026-06-05 - Complete reconstruction to add some new features like context reuse and scope isolation
    3.1 - 2026-12-13 - added support for loginhint parameter in interactive authentication
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false, HelpMessage = "Microsoft Graph permission scopes required by the script, for example: ('User.Read.All','DeviceManagementManagedDevices.ReadWrite.All')")]
        [string[]]$AuthRequiredScopes   = @('User.Read.All'),

        [Parameter(Mandatory = $false, HelpMessage = "Tenant ID for app-only authentication or a specific target tenant")]
        [string]$AuthTenantId,

        [Parameter(Mandatory = $false, HelpMessage = "Application (client) ID for app-only authentication or a user-assigned managed identity")]
        [string]$AuthClientId,

        [Parameter(Mandatory = $false, HelpMessage = "Client secret for app-only authentication")]
        [object]$AuthClientSecret,

        [Parameter(Mandatory = $false, HelpMessage = "Certificate subject name for certificate-based authentication")]
        [string]$AuthCertName,

        [Parameter(Mandatory = $false, HelpMessage = "Certificate thumbprint for certificate-based authentication")]
        [string]$AuthCertThumbprint,

        [Parameter(Mandatory = $false, HelpMessage = "Path to the certificate file (.pfx or .cer) for certificate-based authentication")]
        [string]$AuthCertPath,

        [Parameter(Mandatory = $false, HelpMessage = "Password for the certificate file when the certificate is password-protected")]
        [SecureString]$AuthCertPassword,

        [Parameter(Mandatory = $false, HelpMessage = "Use device code flow for interactive sign-in")]
        [switch]$AuthUseDeviceCode,

        [Parameter(Mandatory = $false, HelpMessage = "Account hint (user principal name) for delegated Graph sign-in; does not force a particular passkey")]
        [string]$AuthLoginHint,

        [Parameter(Mandatory = $false, HelpMessage = "Context persistence scope. 'Process' isolates the connection to the current process.")]
        [ValidateSet('Process', 'CurrentUser')]
        [string]$AuthContextScope       = 'CurrentUser',

        [Parameter(Mandatory = $false, HelpMessage = "Microsoft Graph cloud environment (Global, USGov, USGovDoD, China, Germany)")]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China', 'Germany')]
        [string]$AuthEnvironment        = 'Global'
    )

    $ErrorActionPreference  = 'Stop'
    $hasClientId            = -not [string]::IsNullOrWhiteSpace($AuthClientId)
    $hasTenantId            = -not [string]::IsNullOrWhiteSpace($AuthTenantId)
    $hasClientSecret        = $false
    if ($null -ne $AuthClientSecret) {
        if ($AuthClientSecret -is [SecureString]) {$hasClientSecret    = ($AuthClientSecret.Length -gt 0)} elseif ($AuthClientSecret -is [string])   {$hasClientSecret    = -not [string]::IsNullOrWhiteSpace($AuthClientSecret)} else                                      {$hasClientSecret    = $true}
    }
    $hasCertInput           = -not [string]::IsNullOrWhiteSpace($AuthCertThumbprint) -or -not [string]::IsNullOrWhiteSpace($AuthCertName) -or -not [string]::IsNullOrWhiteSpace($AuthCertPath)
    $hasManagedIdentity     = ((-not [string]::IsNullOrWhiteSpace($env:IDENTITY_ENDPOINT) -and -not [string]::IsNullOrWhiteSpace($env:IDENTITY_HEADER)) -or-not [string]::IsNullOrWhiteSpace($env:MSI_ENDPOINT))
    if (($hasClientSecret -or $hasCertInput) -and -not ($hasClientId -and $hasTenantId))    { throw 'App-only credentials require both AuthClientId and AuthTenantId.' }
    $authMethod             = if ($hasClientSecret -and $hasClientId -and $hasTenantId)     { 'ClientSecret' } elseif ($hasCertInput -and $hasClientId -and $hasTenantId)                              { 'Certificate' } elseif ($hasManagedIdentity)                                                            { 'ManagedIdentity' } else                                                                                    { 'Interactive' }
    $hasLoginHint = -not [string]::IsNullOrWhiteSpace($AuthLoginHint)
    if ($hasLoginHint) {
        $AuthLoginHint = $AuthLoginHint.Trim()
        if ($authMethod -ne 'Interactive') { throw 'AuthLoginHint is supported only for delegated Graph sign-in.' }
    }

    Write-Verbose "Using Graph authentication method: $authMethod"

    try {
        $existing   = Get-MgContext -ErrorAction SilentlyContinue
        if ($existing) {
            $environmentMatches = ($existing.Environment -eq $AuthEnvironment) -or (-not $existing.Environment -and $AuthEnvironment -eq 'Global')
            if ($authMethod -eq 'Interactive') {
                $currentScopes = @($existing.Scopes)
                $missingScopes = @($AuthRequiredScopes | Where-Object { $_ -notin $currentScopes })
                $canReuse = $environmentMatches -and $missingScopes.Count -eq 0 -and $existing.AuthType -eq 'Delegated'
                if ($AuthUseDeviceCode -and $existing.TokenCredentialType -ne 'DeviceCode') { $canReuse = $false }
                if ($hasLoginHint -and $existing.Account -ne $AuthLoginHint) { $canReuse = $false }
                if ($hasLoginHint) {
                    $storedHint = $existing.PSObject.Properties['LoginHint']
                    if (-not $storedHint -or [string]$storedHint.Value -ne $AuthLoginHint) {
                        $canReuse = $false
                        Write-Verbose 'The existing Graph context does not carry the requested login hint; reconnecting to apply it.'
                    }
                }
            }
            else {
                $clientMatches = (-not $hasClientId) -or ($existing.ClientId -eq $AuthClientId)
                $canReuse = $environmentMatches -and $clientMatches -and $existing.AuthType -ne 'Delegated'
            }
            $tenantMatches = (-not $hasTenantId) -or ($existing.TenantId -eq $AuthTenantId)
            [guid]$tenantGuid = [guid]::Empty
            if ($canReuse -and -not $tenantMatches -and
                -not [guid]::TryParse($AuthTenantId, [ref]$tenantGuid)) {
                $authority = switch ($AuthEnvironment) {
                    'USGov' { 'https://login.microsoftonline.us' }
                    'USGovDoD' { 'https://login.microsoftonline.us' }
                    'China' { 'https://login.partner.microsoftonline.cn' }
                    'Germany' { 'https://login.microsoftonline.de' }
                    default { 'https://login.microsoftonline.com' }
                }
                try {
                    $tenantSegment = [uri]::EscapeDataString($AuthTenantId)
                    $metadata = Invoke-RestMethod -Uri "$authority/$tenantSegment/v2.0/.well-known/openid-configuration" `
                        -TimeoutSec 10 -MaximumRedirection 0 -ErrorAction Stop
                    $expectedIssuer = "$authority/$($existing.TenantId)/v2.0"
                    $tenantMatches = [string]$metadata.issuer -eq $expectedIssuer
                }
                catch {
                    Write-Warning "Could not verify the Graph tenant domain; a new connection will be attempted. $($_.Exception.Message)"
                }
            }
            if ($canReuse -and $tenantMatches) {
                Write-Verbose 'Reusing existing compatible Microsoft Graph context.'
                return $existing.Account
            }
            Write-Verbose 'The existing Graph context does not match; connecting without clearing its token cache.'
        }
    }
    catch { Write-Verbose "No reusable Graph context found. Continuing with a fresh connection. $($_.Exception.Message)" }

    $connectParams          = @{ NoWelcome = $true; ContextScope = $AuthContextScope }
    if ($AuthEnvironment -ne 'Global') {
        $connectParams['Environment'] = $AuthEnvironment
        Write-Verbose "Using Microsoft Graph environment: $AuthEnvironment"
    }

    switch ($authMethod) {
        'ManagedIdentity' {
            if (-not $env:IDENTITY_ENDPOINT -or -not $env:IDENTITY_HEADER) { throw 'Managed Identity environment variables are not set.' }
            $connectParams['Identity'] = $true
            if ($hasClientId) { $connectParams['ClientId'] = $AuthClientId }
        }

        'ClientSecret' {
            if (-not $hasClientId -or -not $hasTenantId) { throw 'ClientSecret authentication requires both AuthClientId and AuthTenantId.' }

            $secureSecret   = if ($AuthClientSecret -is [SecureString]) { $AuthClientSecret } elseif ($AuthClientSecret -is [string]) { ConvertTo-SecureString -String $AuthClientSecret -AsPlainText -Force } else { throw 'AuthClientSecret must be either a string or SecureString.' }

            $connectParams['TenantId'] = $AuthTenantId
            $connectParams['ClientSecretCredential'] = [System.Management.Automation.PSCredential]::new($AuthClientId, $secureSecret)
        }

        'Certificate' {
            if (-not $hasClientId -or -not $hasTenantId) { throw 'Certificate authentication requires both AuthClientId and AuthTenantId.' }

            $connectParams['ClientId'] = $AuthClientId
            $connectParams['TenantId'] = $AuthTenantId

            if ($AuthCertThumbprint) { $connectParams['CertificateThumbprint'] = $AuthCertThumbprint }
            elseif ($AuthCertName) { $connectParams['CertificateName'] = $AuthCertName }
            elseif ($AuthCertPath) {
                if (-not (Test-Path -Path $AuthCertPath)) { throw "Certificate file not found: $AuthCertPath" }

                try {
                    [System.Security.Cryptography.X509Certificates.X509Certificate2]$cert           = $null
                    [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]$keyFlags    = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet

                    if ('System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]) {
                        $plainPassword  = if ($AuthCertPassword) { [System.Net.NetworkCredential]::new('', $AuthCertPassword).Password } else { $null }
                        $cert           = [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12FromFile($AuthCertPath, $plainPassword, $keyFlags)
                    }
                    elseif ($AuthCertPassword) { $cert   = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($AuthCertPath, $AuthCertPassword, $keyFlags) }
                    else { $cert   = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($AuthCertPath, [string]::Empty, $keyFlags) }

                    if (-not $cert.HasPrivateKey) { throw 'Certificate does not contain a private key, which is required for authentication.' }

                    $connectParams['Certificate'] = $cert
                }
                catch { throw "Failed to load certificate: $($_.Exception.Message)" }
            }
            else { throw 'No certificate specified. Use AuthCertThumbprint, AuthCertName, or AuthCertPath.' }
        }

        'Interactive' {
            $connectParams['Scopes'] = @($AuthRequiredScopes)
            if ($hasLoginHint) {
                if (-not (Get-Command Connect-MgGraph -ErrorAction Stop).Parameters.ContainsKey('LoginHint')) {
                    throw 'The installed Microsoft.Graph.Authentication module does not support LoginHint. Update the module and start a new PowerShell session.'
                }
                $connectParams['LoginHint'] = $AuthLoginHint
            }
            if ($hasTenantId) { $connectParams['TenantId'] = $AuthTenantId }
            if ($AuthUseDeviceCode) { $connectParams['UseDeviceAuthentication'] = $true }
        }
    }

    try { Connect-MgGraph @connectParams -ErrorAction Stop -Verbose:$false | Out-Null }
    catch { throw "Failed to connect to Microsoft Graph: $($_.Exception.Message)" }

    $currentContext         = Get-MgContext -ErrorAction Stop
    if ($authMethod -eq 'Interactive') {
        if ($hasLoginHint -and $currentContext.Account -ne $AuthLoginHint) {
            throw "Graph signed in as '$($currentContext.Account)' instead of the requested account '$AuthLoginHint'."
        }
        $currentScopes  = @($currentContext.Scopes)
        $missingScopes  = @($AuthRequiredScopes | Where-Object { $_ -notin $currentScopes })
        if ($missingScopes.Count -gt 0) {
            Write-Host "Missing Microsoft Graph permissions: $($missingScopes -join ', '). Grant admin consent and reconnect."
            throw "Missing required Graph scopes after connecting: $($missingScopes -join ', ')"
        }
    }

    Write-Verbose "Connected as: $($currentContext.Account)"
    return $currentContext.Account
}
function Invoke-MgGraphRequestStrict {
    <#
.SYNOPSIS
    Plain Graph GET that throws on every failure and only retries throttling (429) and 503 errors.
.DESCRIPTION
    For safety-critical single reads such as the roundtrip test. Unlike Invoke-MgGraphRequestSingle it adds no
    paging or query parameters, returns the raw response (so single entities and response-shape checks work),
    rewrites no errors and writes no warnings or errors, so callers' try/finally blocks always run and the
    logger cannot end the script. Retries are capped and short so polling loops stay predictable: the wait is
    the larger of the exponential backoff and the Retry-After of the response, never more than 30 seconds.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Graph URI to read (GET only)")]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$GraphUri,

        [Parameter(Mandatory = $false, HelpMessage = "Additional attempts after the first request for throttled (429/503) responses. Default is 2")]
        [ValidateRange(0, 5)]
        [int]$GraphMaxRetry = 2,

        [Parameter(Mandatory = $false, HelpMessage = "Base delay in milliseconds for exponential backoff. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$GraphWaitTime = 1000
    )

    # Self-contained helpers. The same three scriptblocks are in Invoke-MgGraphRequestSingle and Invoke-MgGraphRequestBatch, so each function can be copied alone
    # Reads a named field from a dictionary or an object, and returns $null when it is missing (also under strict mode). The leading comma returns an array value as one object
    $ReadField      = {
        param($Object, [string]$Name)
        if ($null -eq $Object) { return $null }
        if ($Object -is [System.Collections.IDictionary]) {
            foreach ($Key in $Object.Keys) { if ([string]::Equals([string]$Key, $Name, [StringComparison]::OrdinalIgnoreCase)) { return , $Object[$Key] } }
            return $null
        }
        $Property   = $Object.PSObject.Properties[$Name]
        if ($null -ne $Property) { return , $Property.Value }
        return $null
    }
    # Returns the Retry-After of a response in milliseconds (0 when there is none). Reads a dictionary or object with a Retry-After property,
    # the typed RetryAfter of HttpResponseHeaders (PowerShell 7) and a WebHeaderCollection (Windows PowerShell). The value is seconds or an HTTP date
    $GetRetryAfter  = {
        param($Headers)
        if ($null -eq $Headers) { return [double]0 }
        $Value      = $null
        if ($Headers -is [System.Collections.Specialized.NameValueCollection]) { $Value = $Headers.Get('Retry-After') } else { $Value = & $ReadField $Headers 'Retry-After' }
        if ($null -eq $Value) {
            $Typed  = & $ReadField  $Headers    'RetryAfter'
            $Delta  = & $ReadField  $Typed      'Delta'
            if ($null -ne $Delta)   { return [math]::Max([double]0, [double]$Delta.TotalMilliseconds) }
            $Date   = & $ReadField $Typed 'Date'
            if ($null -ne $Date)    { return [math]::Max([double]0, [double]($Date - [datetimeoffset]::UtcNow).TotalMilliseconds) }
            return [double]0
        }
        [string]$Text               = [string](@($Value)[0])
        [long]$Seconds              = 0
        if ([long]::TryParse($Text, [ref]$Seconds) -and $Seconds -ge 0) { return [double]$Seconds * 1000 }
        [datetimeoffset]$DateValue  = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse($Text, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$DateValue)) { return [math]::Max([double]0, [double]($DateValue - [datetimeoffset]::UtcNow).TotalMilliseconds) }
        Write-Warning "Invalid Retry-After header '$Text', using exponential backoff."
        return [double]0
    }
    # Returns the HTTP status (0 when unknown), message, details (message and Graph error body), throttling flag and Retry-After of an error record.
    # The status is on Exception.Response in PowerShell 7 and only in the message for some Graph SDK errors. A 429 or 503 in the text must stand alone
    $GetErrorInfo   = {
        param([System.Management.Automation.ErrorRecord]$ErrorRecord)
        $Exception                  = $ErrorRecord.Exception
        [string]$Message            = [string]$Exception.Message
        [string]$Details            = $Message
        if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $Details += ' ' + $ErrorRecord.ErrorDetails.Message }
        [int]$StatusCode            = 0
        $Headers                    = $null
        $ResponseProperty           = $Exception.PSObject.Properties['Response']
        $ExceptionStatusProperty    = $Exception.PSObject.Properties['StatusCode']
        if ($null -ne $ResponseProperty -and $null -ne $ResponseProperty.Value) {
            $Response   = $ResponseProperty.Value
            if ($null -ne $Response.PSObject.Properties['StatusCode']) { $StatusCode = [int]$Response.StatusCode }
            if ($null -ne $Response.PSObject.Properties['Headers']) { $Headers = $Response.Headers }
        }
        elseif ($null -ne $ExceptionStatusProperty -and $null -ne $ExceptionStatusProperty.Value) { $StatusCode = [int]$ExceptionStatusProperty.Value }
        elseif ($Message -match 'status code does not indicate success:\s*(\d{3})') { $StatusCode = [int]$Matches[1] }
        [string]$ThrottlePattern    = 'TooManyRequests|Too Many Requests|ServiceUnavailable|Service Unavailable|(?<![0-9A-Za-z])(429|503)(?![0-9A-Za-z])'
        return [PSCustomObject]@{
            StatusCode              = $StatusCode
            Message                 = $Message
            Details                 = $Details
            IsThrottled             = [bool]($StatusCode -in 429, 503 -or $Details -match $ThrottlePattern)
            RetryAfterMilliseconds  = [double](& $GetRetryAfter $Headers)
        }
    }

    for ($Attempt = 0; $Attempt -le $GraphMaxRetry; $Attempt++) {
        try { return Invoke-MgGraphRequest -Method GET -Uri $GraphUri -OutputType PSObject -ErrorAction Stop -Verbose:$false }
        catch {
            # Any error that is not throttling, and the error of the last attempt, is thrown unchanged
            $ErrorInfo              = & $GetErrorInfo $_
            [bool]$IsLastAttempt    = $Attempt -ge $GraphMaxRetry
            if ($IsLastAttempt -or -not $ErrorInfo.IsThrottled) { throw }
            [double]$Backoff        = $GraphWaitTime * [math]::Pow(2, $Attempt)
            [int]$Delay             = [math]::Min([math]::Max($Backoff, $ErrorInfo.RetryAfterMilliseconds), 30000)
            Write-Verbose "Graph throttled (HTTP $($ErrorInfo.StatusCode)), retry $($Attempt + 1)/$GraphMaxRetry in $Delay ms."
            Start-Sleep -Milliseconds $Delay
        }
    }
}
function Invoke-MgGraphRequestSingle {
<#
.SYNOPSIS
    Makes a single Graph API call with Invoke-MgGraphRequest and support for filtering, property selection, and count queries.
.DESCRIPTION
    Makes Graph API calls using Invoke-MgGraphRequest but add automatic pagination, throttling handling, and exponential backoff retry logic.
    Supports filtering, property selection, and count queries. Returns all pages of results automatically.
    Handles skip token expiration by restarting query with smaller page size and deduplication.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 2.6

    Version History:
    1.0 - Initial version
    2.0 - Fixed some small bugs with throttling handling
    2.1 - Added more error handling for Post/Patch methods
    2.2 - Added skip token expiration recovery with automatic restart and deduplication
    2.3 - Added streaming mode (GraphPageProcessor) that processes pages as they arrive instead of accumulating them to save memory
    2.4 - Added GraphFailOnIncompleteResult so callers can refuse a partial result after an unrecoverable skip token expiry
    2.5 - Fixed error/status and Retry-After parsing, PowerShell 5.1 compatibility, strict-mode response handling and skip token recovery.
    2.6 - Added ShouldProcess for POST, PATCH and DELETE, returning WhatIf when declined. GET is unchanged.Added GraphBaseUri for the national clouds (USGov, USGovDoD, China)
#>
    [CmdletBinding(SupportsShouldProcess)]
    Param(
        [Parameter(Mandatory = $false, HelpMessage = "The Graph API version ('beta' or 'v1.0')")]
        [ValidateSet('beta', 'v1.0')]
        [string]$GraphRunProfile    = "v1.0",

        [Parameter(Mandatory = $false, HelpMessage = "The HTTP method for the request(e.g., 'GET', 'PATCH', 'POST', 'DELETE')")]
        [ValidateSet('GET', 'PATCH', 'POST', 'DELETE')]
        [String]$GraphMethod        = "GET",

        [Parameter(Mandatory = $true, HelpMessage = "The Graph API endpoint path to target (e.g., 'me', 'users', 'groups')")]
        [ValidateNotNullOrEmpty()]
        [string]$GraphObject,

        [Parameter(Mandatory = $false, HelpMessage = "Request body for POST/PATCH operations")]
        [string[]]$GraphBody,

        [Parameter(Mandatory = $false, HelpMessage = "Graph API properties to include")]
        [string[]]$GraphProperties,

        [Parameter(Mandatory = $false, HelpMessage = "Graph API filters to apply")]
        [string]$GraphFilters,

        [Parameter(Mandatory = $false, HelpMessage = "Page size (Default is 500 for better stability)")]
        [ValidateRange(1, 1000)]
        [int]$GraphPageSize         = 500,

        [Parameter(Mandatory = $false, HelpMessage = "Skip pagination and only get the first page. (Default is false)")]
        [bool]$GraphSkipPagination  = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Include count of total items. Adds ConsistencyLevel header. (Default is false)")]
        [bool]$GraphCount           = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Delay in milliseconds between requests if throttled")]
        [ValidateRange(100, 5000)]
        [int]$GraphWaitTime         = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for failed requests when throttled")]
        [ValidateRange(1, 10)]
        [int]$GraphMaxRetry         = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Streaming mode: Scriptblock inside that receives each page of items. Pages are processed as they arrive and the function returns the number of items processed")]
        [scriptblock]$GraphPageProcessor,

        [Parameter(Mandatory = $false, HelpMessage = "Streaming mode only: keep a set of seen item ids so a restart after an expired skip token does not deliver items twice")]
        [bool]$GraphStreamTrackIds  = $true,

        [Parameter(Mandatory = $false, HelpMessage = "Streaming mode only: optionally force garbage collection after this many pages (Default is 0, disabled)")]
        [ValidateRange(0, 1000)]
        [int]$GraphStreamGcInterval = 0,

        [Parameter(Mandatory = $false, HelpMessage = "Throw instead of returning a partial result when an expired skip token cannot be recovered. Default is to warn and return what was retrieved")]
        [switch]$GraphFailOnIncompleteResult,

        [Parameter(Mandatory = $false, HelpMessage = "Graph host of the cloud (for example 'https://graph.microsoft.us' for USGov). Default is 'https://graph.microsoft.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$GraphBaseUri       = 'https://graph.microsoft.com'
    )

    Begin {
        # Self-contained helpers. The same three scriptblocks are in Invoke-MgGraphRequestStrict and Invoke-MgGraphRequestBatch, so each function can be copied alone
        # Reads a named field from a dictionary or an object, and returns $null when it is missing (also under strict mode). The leading comma returns an array value as one object
        $ReadField                                              = {
            param($Object, [string]$Name)
            if ($null -eq $Object) { return $null }
            if ($Object -is [System.Collections.IDictionary]) {
                foreach ($Key in $Object.Keys) { if ([string]::Equals([string]$Key, $Name, [StringComparison]::OrdinalIgnoreCase)) { return , $Object[$Key] } }
                return $null
            }
            $Property   = $Object.PSObject.Properties[$Name]
            if ($null -ne $Property) { return , $Property.Value }
            return $null
        }
        # Returns the Retry-After of a response in milliseconds (0 when there is none). Reads a dictionary or object with a Retry-After property,
        # the typed RetryAfter of HttpResponseHeaders (PowerShell 7) and a WebHeaderCollection (Windows PowerShell). The value is seconds or an HTTP date
        $GetRetryAfter                                          = {
            param($Headers)
            if ($null -eq $Headers) { return [double]0 }
            $Value                      = $null
            if ($Headers -is [System.Collections.Specialized.NameValueCollection]) { $Value = $Headers.Get('Retry-After') } else { $Value = & $ReadField $Headers 'Retry-After' }
            if ($null -eq $Value) {
                $Typed  = & $ReadField  $Headers    'RetryAfter'
                $Delta  = & $ReadField  $Typed      'Delta'
                if ($null -ne $Delta) { return [math]::Max([double]0, [double]$Delta.TotalMilliseconds) }
                $Date   = & $ReadField $Typed 'Date'
                if ($null -ne $Date) { return [math]::Max([double]0, [double]($Date - [datetimeoffset]::UtcNow).TotalMilliseconds) }
                return [double]0
            }
            [string]$Text               = [string](@($Value)[0])
            [long]$Seconds              = 0
            if ([long]::TryParse($Text, [ref]$Seconds) -and $Seconds -ge 0) { return [double]$Seconds * 1000 }
            [datetimeoffset]$DateValue  = [datetimeoffset]::MinValue
            if ([datetimeoffset]::TryParse($Text, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$DateValue)) { return [math]::Max([double]0, [double]($DateValue - [datetimeoffset]::UtcNow).TotalMilliseconds) }
            Write-Warning "Invalid Retry-After header '$Text', using exponential backoff."
            return [double]0
        }
        # Returns the HTTP status (0 when unknown), message, details (message and Graph error body), throttling flag and Retry-After of an error record.
        # The status is on Exception.Response in PowerShell 7 and only in the message for some Graph SDK errors. A 429 or 503 in the text must stand alone
        $GetErrorInfo                                           = {
            param([System.Management.Automation.ErrorRecord]$ErrorRecord)
            $Exception                  = $ErrorRecord.Exception
            [string]$Message            = [string]$Exception.Message
            [string]$Details            = $Message
            if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $Details += ' ' + $ErrorRecord.ErrorDetails.Message }
            [int]$StatusCode            = 0
            $Headers                    = $null
            $ResponseProperty           = $Exception.PSObject.Properties['Response']
            $ExceptionStatusProperty    = $Exception.PSObject.Properties['StatusCode']
            if ($null -ne $ResponseProperty -and $null -ne $ResponseProperty.Value) {
                $Response   = $ResponseProperty.Value
                if ($null -ne $Response.PSObject.Properties['StatusCode']) { $StatusCode = [int]$Response.StatusCode }
                if ($null -ne $Response.PSObject.Properties['Headers']) { $Headers = $Response.Headers }
            }
            elseif ($null -ne $ExceptionStatusProperty -and $null -ne $ExceptionStatusProperty.Value) { $StatusCode = [int]$ExceptionStatusProperty.Value }
            elseif ($Message -match 'status code does not indicate success:\s*(\d{3})') { $StatusCode = [int]$Matches[1] }
            [string]$ThrottlePattern    = 'TooManyRequests|Too Many Requests|ServiceUnavailable|Service Unavailable|(?<![0-9A-Za-z])(429|503)(?![0-9A-Za-z])'
            return [PSCustomObject]@{
                StatusCode              = $StatusCode
                Message                 = $Message
                Details                 = $Details
                IsThrottled             = [bool]($StatusCode -in 429, 503 -or $Details -match $ThrottlePattern)
                RetryAfterMilliseconds  = [double](& $GetRetryAfter $Headers)
            }
        }

        # Initialize variables
        [nullable[int]]$TotalCount                              = $null
        [System.Collections.ArrayList]$PsobjectResults          = [System.Collections.ArrayList]::new()
        [int]$RetryCount                                        = 0
        [string]$Uri                                            = "$GraphBaseUri/$GraphRunProfile/$GraphObject"
        [System.Collections.ArrayList]$GraphQueryParams         = [System.Collections.ArrayList]::new()

        # Streaming mode state
        [bool]$StreamMode                                       = $null -ne $GraphPageProcessor
        [long]$ProcessedCount                                   = 0
        [int]$SkipTokenRestarts                                 = 0

        # Skip token recovery variables (only used if needed, or up front in streaming mode since processed pages cannot be revisited)
        [string]$BaseUri                                        = $Uri
        [System.Collections.Generic.HashSet[string]]$SeenIds    = $null
        if ($StreamMode -and $GraphStreamTrackIds) { $SeenIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }

        # Add Count parameter to Query if requested
        if ($GraphCount) { [void]$GraphQueryParams.Add("`$count=true") }

        # Add page size parameter to Query if specified
        if ($GraphMethod -eq 'GET') { [void]$GraphQueryParams.Add("`$top=$GraphPageSize") }

        # Add properties to Query if specified
        if ($GraphProperties) {
            [string]$Select = $GraphProperties -join ','
            [void]$GraphQueryParams.Add("`$select=$Select")
        }

        # Add filters to Query if specified
        if ($GraphFilters) { [void]$GraphQueryParams.Add("`$filter=$([System.Uri]::EscapeDataString($GraphFilters))") }

        # Combine query parameters into URI
        if ($GraphQueryParams.Count -gt 0) { $Uri += "?" + ($GraphQueryParams -join '&') }
    }

    Process {
        # Only requests that change data are gated. GET requests only read, so they also run in preview (-WhatIf) mode
        if ($GraphMethod -ne 'GET' -and -not $PSCmdlet.ShouldProcess("$GraphMethod $GraphObject", 'Send the Graph request')) {
            Write-Verbose "WhatIf: Would send $GraphMethod $GraphObject"
            return [PSCustomObject]@{ id = $GraphObject; status = 0; note = 'WhatIf' }
        }
        do {
            try {
                Write-Verbose "Making request to: $Uri"
                $I  = 1
                do {
                    $Response       = $null
                    Write-Verbose "Requesting page $I with $GraphPageSize items"
                    # Set default parameters for Invoke-MgGraphRequest
                    $Params         = @{
                        Method      = $GraphMethod
                        Uri         = $Uri
                        ErrorAction = 'Stop'
                        OutputType  = 'PSObject'
                        Verbose     = $false
                    }
                    # Add ConsistencyLevel header if Count is requested
                    if ($GraphCount) { $Params['Headers'] = @{ 'ConsistencyLevel' = 'eventual' } }

                    # Add additional parameters based on method
                    if ($GraphMethod -in 'POST', 'PATCH') {
                        $Params['Body'] = $GraphBody
                        if (-not $Params.ContainsKey('Headers')) { $Params['Headers'] = @{} }
                        $Params['Headers']['Content-Type'] = 'application/json'
                        Write-Verbose "Request body: $($GraphBody | ConvertTo-Json -Depth 10)"
                    }
                    # Send request to Graph API
                    try {
                        $Response   = Invoke-MgGraphRequest @Params
                        Write-Verbose "Request successful"
                    }
                    catch {
                        # Check if this is an expired skip token error (the Graph error body is in ErrorDetails)
                        [string]$InnerErrorText = $_.Exception.Message
                        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $InnerErrorText += ' ' + $_.ErrorDetails.Message }
                        if ($InnerErrorText -match "Skip token.*expired|Skip token is null") {
                            [long]$ItemsSoFar   = if ($StreamMode) { $ProcessedCount } else { $PsobjectResults.Count }
                            $SkipTokenRestarts++
                            if ($SkipTokenRestarts -gt $GraphMaxRetry) {
                                if ($GraphFailOnIncompleteResult) { throw "Incomplete Graph result: the skip token expired again at page $I after $ItemsSoFar items and $GraphMaxRetry restarts." }
                                Write-Warning "Skip token expired again at page $I after $ItemsSoFar items and $GraphMaxRetry restarts. Returning what was retrieved so far."
                                $Uri    = $null
                                break
                            }
                            Write-Warning "Skip token expired at page $I after $ItemsSoFar items. Restarting (attempt $SkipTokenRestarts/$GraphMaxRetry) with a smaller page size..."

                            # Initialize deduplication on first skip token failure
                            if ($null -eq $SeenIds) {
                                if ($StreamMode) {
                                    # Processed pages are gone, so nothing to deduplicate against, the caller accepted this by disabling GraphStreamTrackIds
                                    Write-Warning "Streaming mode without id tracking: the first $ItemsSoFar items may be delivered again after the restart"
                                }
                                else {
                                    $SeenIds    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                                    $PsobjectResults | Where-Object { $_.id } | ForEach-Object { [void]$SeenIds.Add($_.id) }
                                }
                            }

                            # Reduce page size (never above the requested size) and rebuild URI
                            $GraphPageSize      = [Math]::Min($GraphPageSize, [Math]::Max([int]($GraphPageSize / 2), 100))
                            $GraphQueryParams.Clear()
                            if ($GraphCount) { [void]$GraphQueryParams.Add("`$count=true") }
                            if ($GraphMethod -eq 'GET') { [void]$GraphQueryParams.Add("`$top=$GraphPageSize") }
                            if ($GraphProperties) { [void]$GraphQueryParams.Add("`$select=$($GraphProperties -join ',')") }
                            if ($GraphFilters) { [void]$GraphQueryParams.Add("`$filter=$([System.Uri]::EscapeDataString($GraphFilters))") }
                            $Uri                = $BaseUri + "?" + ($GraphQueryParams -join '&')
                            # continue (not break) re-enters the page loop with the rebuilt URI, already seen ids are skipped via $SeenIds
                            $I                  = 1
                            continue
                        }
                        Write-Verbose "Request failed with error: $($_.Exception.Message)"
                        throw
                    }
                    if ($GraphMethod -in 'POST', 'PATCH', 'DELETE') { return $Response }

                    # Add items (with deduplication if skip token recovery active). A response without a value property is a single entity
                    $ValueProperty      = $Response.PSObject.Properties['value']
                    if ($null -eq $ValueProperty) { $PageItems = @($Response) } elseif ($null -eq $ValueProperty.Value) { $PageItems = @() } else { $PageItems = @($ValueProperty.Value) }
                    if ($PageItems) {
                        if ($null -ne $SeenIds) {
                            [System.Collections.Generic.List[object]]$UniqueItems   = [System.Collections.Generic.List[object]]::new($PageItems.Count)
                            foreach ($item in $PageItems) {
                                # Property lookup instead of $item.id so items without an id do not throw under strict mode.
                                # Items without an id cannot be deduplicated and are passed through unchanged.
                                $ItemIdProperty = $item.PSObject.Properties['id']
                                if (-not $ItemIdProperty -or -not $ItemIdProperty.Value) { $UniqueItems.Add($item); continue }
                                if (-not $SeenIds.Contains([string]$ItemIdProperty.Value)) {
                                    $UniqueItems.Add($item)
                                    [void]$SeenIds.Add([string]$ItemIdProperty.Value)
                                }
                            }
                            $PageItems                                              = $UniqueItems
                        }
                        if ($StreamMode) {
                            # Hand the page to the caller and drop it, nothing from this page is kept in this function
                            if ($PageItems.Count -gt 0) { $null = & $GraphPageProcessor $PageItems }
                            $ProcessedCount += $PageItems.Count
                            $PageItems      = $null
                            $UniqueItems    = $null
                            if ($GraphStreamGcInterval -gt 0 -and ($I % $GraphStreamGcInterval) -eq 0) { [System.GC]::Collect() }
                        }
                        else { [void]$PsobjectResults.AddRange($PageItems) }
                    }

                    # Capture count from first response if requested
                    $CountProperty      = $Response.PSObject.Properties['@odata.count']
                    if ($GraphCount -and $null -eq $TotalCount -and $CountProperty -and $CountProperty.Value) {
                        $TotalCount = $CountProperty.Value
                        Write-Verbose "Total count available: $TotalCount items"
                    }
                    [long]$RunningTotal = if ($StreamMode) { $ProcessedCount } else { $PsobjectResults.Count }
                    Write-Verbose "Retrieved page $I, Now total: $RunningTotal items"

                    # Check for next page
                    if ($GraphSkipPagination) {
                        Write-Verbose "SkipPagination enabled, stopping after first page"
                        $Uri    = $null
                    }
                    elseif ($Response.PSObject.Properties.Name -contains '@odata.nextLink') {
                        if ($Response.'@odata.nextLink') {
                            $Uri    = $Response.'@odata.nextLink'
                            Write-Verbose "Next page found: $Uri"
                        }
                        else {
                            Write-Verbose "No @odata.nextLink value, stopping pagination"
                            $Uri    = $null
                        }
                    }
                    else {
                        Write-Verbose "No more pages found"
                        $Uri    = $null
                    }

                    $I++
                } while ($Uri)
                if ($StreamMode) {
                    Write-Verbose "Completed pagination. Streamed $ProcessedCount items to the page processor"
                    return $ProcessedCount
                }
                Write-Verbose "Completed pagination. Returning array with $($PsobjectResults.Count) items"

                # Return results with count if requested
                if ($GraphCount -and $null -ne $TotalCount) {
                    return [PSCustomObject]@{
                        Items   = $PsobjectResults
                        Count   = $TotalCount
                    }
                }
                return $PsobjectResults # Success, return results and exit retry loop
            }
            catch {
                $ErrorRecord                = $_
                # An incomplete result the caller refused must not be retried or swallowed
                if ($ErrorRecord.Exception.Message -like 'Incomplete Graph result:*') { throw }
                # One read of the status code, the error text (message and Graph error body), the throttling flag and the Retry-After delay
                $ErrorInfo                  = & $GetErrorInfo $ErrorRecord
                [string]$ErrorMessage       = $ErrorInfo.Message
                [string]$FullErrorString    = $ErrorInfo.Details
                [int]$StatusCode            = $ErrorInfo.StatusCode
                Write-Warning "Request failed (Retry attempt $($RetryCount + 1)/$GraphMaxRetry): $ErrorMessage"

                # Throttling (429) and temporary service errors (503): wait for the larger of Retry-After and the exponential backoff
                if ($ErrorInfo.IsThrottled) {
                    [double]$Backoff    = $GraphWaitTime * [math]::Pow(2, $RetryCount)
                    [int]$Delay         = [math]::Min([math]::Max($Backoff, $ErrorInfo.RetryAfterMilliseconds), 60000)
                    Write-Warning "Throttling detected (HTTP $StatusCode). Waiting $Delay milliseconds before retrying."
                    Start-Sleep -Milliseconds $Delay
                }
                # Check if the error has an HTTP status code (standard HTTP errors)
                elseif ($StatusCode -gt 0) {
                    # Use switch to handle specific status codes. Inside the switch $_ is the status code, so the error is read from $ErrorRecord
                    switch ($StatusCode) {
                        { $_ -eq 404 } {
                            # Not Found
                            # For DELETE operations, 404 means already deleted - treat as success
                            if ($GraphMethod -eq 'DELETE') {
                                Write-Verbose "Resource not found (404) - treating as already deleted"
                                return [PSCustomObject]@{ id = $GraphObject; status = 204; note = 'Already deleted' }
                            }
                            Write-Warning "Resource not found (404). Error: $ErrorMessage"
                            throw "$ErrorMessage (Object Deleted/No User License)"
                        }
                        { $_ -eq 400 } {
                            # Bad Request
                            if ($ErrorMessage -match "Skip token.*expired|Skip token is null" -or $FullErrorString -match "Skip token.*expired|Skip token is null") {
                                # Fallback - should normally be handled in inner try-catch
                                if ($GraphFailOnIncompleteResult) { throw "Incomplete Graph result: the skip token expired and the request could not be restarted." }
                                if ($StreamMode) {
                                    Write-Warning "Skip token expired (outer catch fallback). Streamed $ProcessedCount items."
                                    return $ProcessedCount
                                }
                                Write-Warning "Skip token expired (outer catch fallback). Returning $($PsobjectResults.Count) items."
                                return $PsobjectResults
                            }
                            if ($ErrorMessage -match "does not have intune license or is deleted" -or $FullErrorString -match "does not have intune license or is deleted") {
                                # Check if no license, common for Intune queries
                                Write-Warning "Object Deleted or User has no Intune license"
                                throw "$ErrorMessage (Object Deleted/No User License)"
                            }
                            # For DELETE operations, "not found" patterns mean already removed - treat as success
                            if ($GraphMethod -eq 'DELETE' -and ($ErrorMessage -imatch 'does not exist|not found|cannot be found|no longer exists|was not found|resource .+ not found' -or $FullErrorString -imatch 'does not exist|not found|cannot be found|no longer exists')) {
                                Write-Verbose "Object already removed or not found (400) - treating as success"
                                return [PSCustomObject]@{ id = $GraphObject; status = 204; note = 'Already removed' }
                            }
                            # For POST operations, "already exists" patterns mean already created - treat as success
                            if ($GraphMethod -eq 'POST' -and ($ErrorMessage -imatch 'already exist|duplicate|conflict|references already exist|object reference already exist' -or $FullErrorString -imatch 'already exist|duplicate|conflict')) {
                                Write-Verbose "Object already exists (400) - treating as success"
                                return [PSCustomObject]@{ id = $GraphObject; status = 200; note = 'Already exists' }
                            }
                            Write-Error "Bad request (400). Error: $ErrorMessage"
                            throw $ErrorRecord
                        }
                        { $_ -eq 403 } {
                            # Forbidden / Access Denied
                            Write-Error "Access denied (403). Error: $ErrorMessage"
                            throw $ErrorRecord
                        }
                        default {
                            # Other HTTP errors - Use generic retry
                            [int]$Delay = [math]::Min(($GraphWaitTime * ([math]::Pow(2, $RetryCount))), 60000)
                            Write-Warning "HTTP error $StatusCode. Waiting $Delay milliseconds before retrying."
                            Start-Sleep -Milliseconds $Delay
                            # Break not needed, will fall through to retry logic below
                        }
                    }
                }
                else {
                    # Non-HTTP errors (e.g., network issues, DNS resolution) - Use generic retry
                    [int]$Delay = [math]::Min(($GraphWaitTime * ([math]::Pow(2, $RetryCount))), 60000)
                    Write-Warning "Non-HTTP error. Waiting $Delay milliseconds before retrying. Error: $ErrorMessage"
                    Start-Sleep -Milliseconds $Delay
                }

                # Increment retry count and check if max retries exceeded ONLY if not already thrown
                $RetryCount++
                if ($RetryCount -gt $GraphMaxRetry) {
                    Write-Error "Request failed after $($GraphMaxRetry) retries. Aborting."
                    throw "Request failed after $($GraphMaxRetry) retries. Last error: $ErrorMessage"
                }
                # If retries not exceeded and error was potentially retryable (e.g., 429, other HTTP, non-HTTP), the loop will continue
            }
        } while ($RetryCount -le $GraphMaxRetry)

        Write-Error "Request failed after $($GraphMaxRetry) retries. Aborting."
        throw "Request failed after $($GraphMaxRetry) retries." # Re-throw the exception after max retries
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
function Invoke-MgGraphRequestBatch {
    <#
.SYNOPSIS
    Sends generic Microsoft Graph requests in JSON batches.
.DESCRIPTION
    Returns an explicit result for every input ID, including failures. Retries only transient,
    missing or malformed responses. Input/serialization errors throw before any requests are sent.
    ResponseMissing identifies missing, duplicate or malformed per-request responses, separately from transport and HTTP failures.
    GraphMaxRetry is the number of additional attempts after the initial request. A server Retry-After longer than
    5 minutes is shortened to 5 minutes. POST, PATCH and DELETE batches ask ShouldProcess once for the whole batch,
    a caller that already approved every object passes -Confirm:$false to avoid a second prompt, while -WhatIf still stops the batch.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 2.1

    Version History:
    1.0 - Initial version
    1.1 - Added version on function to keep track of changes, minor bug fixes
    1.2 - Added more error handling for Post/Patch methods
    1.3 - Added a new parameter GraphNoObjectIdInUrl to allow requests where objectId should not be appended to the URL
    2.0 - Major update: Explicit results, selective retries and opt-in idempotent error handling.
    2.1 - Added ShouldProcess for POST, PATCH and DELETE, returning WhatIf when declined. GET is unchanged.Added GraphBaseUri for the national clouds (USGov, USGovDoD, China)
#>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Objects with unique nonempty id values and optional per-object body")]
        [AllowEmptyCollection()]
        [object[]]$GraphObjects,

        [Parameter(Mandatory = $true, HelpMessage = "Graph resource path to call for each object (for example 'deviceManagement/managedDevices')")]
        [ValidateNotNullOrEmpty()]
        [string]$GraphObject,

        [Parameter(Mandatory = $false, HelpMessage = "HTTP method used for each batch request (GET, POST, PATCH or DELETE)")]
        [ValidateSet('GET', 'POST', 'PATCH', 'DELETE')]
        [string]$GraphMethod        = 'GET',

        [Parameter(Mandatory = $false, HelpMessage = "Do not append each object's ID to the Graph resource path. Default is false")]
        [bool]$GraphNoObjectIdInUrl = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Path suffix or query string to append after the resource path and optional object ID (for example, '/users/`$ref')")]
        [string]$GraphQuery,

        [Parameter(Mandatory = $false, HelpMessage = "Default POST/PATCH request body, used when an input object has no body property")]
        [object]$GraphBody,

        [Parameter(Mandatory = $false, HelpMessage = "Graph API properties to include in the response (`$select)")]
        [string[]]$GraphProperties,

        [Parameter(Mandatory = $false, HelpMessage = "Graph API filter expression to apply (`$filter)")]
        [string]$GraphFilters,

        [Parameter(Mandatory = $false, HelpMessage = "Treat POST 400 already-exists messages as success, only use for idempotent relationship creation")]
        [switch]$GraphTreatAlreadyExistsAsSuccess,

        [Parameter(Mandatory = $false, HelpMessage = "Treat DELETE 404 responses as success")]
        [switch]$GraphTreatNotFoundAsSuccess,

        [Parameter(Mandatory = $false, HelpMessage = "The Graph API version ('beta' or 'v1.0')")]
        [ValidateSet('beta', 'v1.0')]
        [string]$GraphRunProfile    = 'v1.0',

        [Parameter(Mandatory = $false, HelpMessage = "Number of requests per batch (max 20)")]
        [ValidateRange(1, 20)]
        [int]$GraphBatchSize        = 20,

        [Parameter(Mandatory = $false, HelpMessage = "Minimum milliseconds between Graph batch requests")]
        [ValidateRange(0, 60000)]
        [int]$GraphBatchIntervalMilliseconds = 0,

        [Parameter(Mandatory = $false, HelpMessage = "Base delay in milliseconds for exponential backoff")]
        [ValidateRange(100, 5000)]
        [int]$GraphWaitTime         = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry rounds for throttled or transient failures")]
        [ValidateRange(0, 10)]
        [int]$GraphMaxRetry         = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Graph host of the cloud (for example 'https://graph.microsoft.us' for USGov). Default is 'https://graph.microsoft.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$GraphBaseUri       = 'https://graph.microsoft.com'
    )
    $ErrorActionPreference                                          = 'Stop'

    # Self-contained helpers. The same three scriptblocks are in Invoke-MgGraphRequestStrict and Invoke-MgGraphRequestSingle, so each function can be copied alone
    # Reads a named field from a dictionary or an object, and returns $null when it is missing (also under strict mode). The leading comma returns an array value as one object
    $ReadField                                                      = {
        param($Object, [string]$Name)
        if ($null -eq $Object) { return $null }
        if ($Object -is [System.Collections.IDictionary]) {
            foreach ($Key in $Object.Keys) { if ([string]::Equals([string]$Key, $Name, [StringComparison]::OrdinalIgnoreCase)) { return , $Object[$Key] } }
            return $null
        }
        $Property   = $Object.PSObject.Properties[$Name]
        if ($null -ne $Property) { return , $Property.Value }
        return $null
    }
    # Returns the Retry-After of a response in milliseconds (0 when there is none). Reads a dictionary or object with a Retry-After property,
    # the typed RetryAfter of HttpResponseHeaders (PowerShell 7) and a WebHeaderCollection (Windows PowerShell). The value is seconds or an HTTP date
    $GetRetryAfter                                                  = {
        param($Headers)
        if ($null -eq $Headers) { return [double]0 }
        $Value                      = $null
        if ($Headers -is [System.Collections.Specialized.NameValueCollection]) { $Value = $Headers.Get('Retry-After') } else { $Value = & $ReadField $Headers 'Retry-After' }
        if ($null -eq $Value) {
            $Typed  = & $ReadField  $Headers    'RetryAfter'
            $Delta  = & $ReadField  $Typed      'Delta'
            if ($null -ne $Delta) { return [math]::Max([double]0, [double]$Delta.TotalMilliseconds) }
            $Date   = & $ReadField $Typed 'Date'
            if ($null -ne $Date) { return [math]::Max([double]0, [double]($Date - [datetimeoffset]::UtcNow).TotalMilliseconds) }
            return [double]0
        }
        [string]$Text               = [string](@($Value)[0])
        [long]$Seconds              = 0
        if ([long]::TryParse($Text, [ref]$Seconds) -and $Seconds -ge 0) { return [double]$Seconds * 1000 }
        [datetimeoffset]$DateValue  = [datetimeoffset]::MinValue
        if ([datetimeoffset]::TryParse($Text, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$DateValue)) { return [math]::Max([double]0, [double]($DateValue - [datetimeoffset]::UtcNow).TotalMilliseconds) }
        Write-Warning "Invalid Retry-After header '$Text', using exponential backoff."
        return [double]0
    }
    # Returns the HTTP status (0 when unknown), message, details (message and Graph error body), throttling flag and Retry-After of an error record.
    # The status is on Exception.Response in PowerShell 7 and only in the message for some Graph SDK errors. A 429 or 503 in the text must stand alone
    $GetErrorInfo                                                   = {
        param([System.Management.Automation.ErrorRecord]$ErrorRecord)
        $Exception                  = $ErrorRecord.Exception
        [string]$Message            = [string]$Exception.Message
        [string]$Details            = $Message
        if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $Details += ' ' + $ErrorRecord.ErrorDetails.Message }
        [int]$StatusCode            = 0
        $Headers                    = $null
        $ResponseProperty           = $Exception.PSObject.Properties['Response']
        $ExceptionStatusProperty    = $Exception.PSObject.Properties['StatusCode']
        if ($null -ne $ResponseProperty -and $null -ne $ResponseProperty.Value) {
            $Response   = $ResponseProperty.Value
            if ($null -ne $Response.PSObject.Properties['StatusCode']) { $StatusCode = [int]$Response.StatusCode }
            if ($null -ne $Response.PSObject.Properties['Headers']) { $Headers = $Response.Headers }
        }
        elseif ($null -ne $ExceptionStatusProperty -and $null -ne $ExceptionStatusProperty.Value) { $StatusCode = [int]$ExceptionStatusProperty.Value }
        elseif ($Message -match 'status code does not indicate success:\s*(\d{3})') { $StatusCode = [int]$Matches[1] }
        [string]$ThrottlePattern    = 'TooManyRequests|Too Many Requests|ServiceUnavailable|Service Unavailable|(?<![0-9A-Za-z])(429|503)(?![0-9A-Za-z])'
        return [PSCustomObject]@{
            StatusCode              = $StatusCode
            Message                 = $Message
            Details                 = $Details
            IsThrottled             = [bool]($StatusCode -in 429, 503 -or $Details -match $ThrottlePattern)
            RetryAfterMilliseconds  = [double](& $GetRetryAfter $Headers)
        }
    }

    [string]$BatchUri                                               = "$GraphBaseUri/$GraphRunProfile/`$batch"
    [System.Collections.Generic.Dictionary[string, object]]$Results = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $Pending                                                        = [System.Collections.Generic.List[object]]::new()
    $Ids                                                            = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $QueryParts                                                     = [System.Collections.Generic.List[string]]::new()
    if ($GraphProperties) { $QueryParts.Add("`$select=$([uri]::EscapeDataString(($GraphProperties -join ',')))") }
    if ($GraphFilters) { $QueryParts.Add("`$filter=$([uri]::EscapeDataString($GraphFilters))") }
    if ($GraphObject -match '^[a-z]+:' -or $GraphObject.Contains('#')) { throw 'GraphObject must be a relative Graph resource path.' }
    foreach ($Object in $GraphObjects) {
        $Id     = [string](& $ReadField $Object 'id')
        if ([string]::IsNullOrWhiteSpace($Id) -or -not $Ids.Add($Id)) { throw "GraphObjects requires unique nonempty IDs, invalid or duplicate ID '$Id'." }
        $Url    = '/' + $GraphObject.Trim('/')
        if (-not $GraphNoObjectIdInUrl) { $Url += '/' + [uri]::EscapeDataString($Id) }
        $Url += $GraphQuery
        if ($QueryParts.Count -gt 0) {
            $Separator  = if ($Url.Contains('?')) { '&' } else { '?' }
            $Url += $Separator + ($QueryParts -join '&')
        }
        $Request    = @{ id = $Id; method = $GraphMethod; url = $Url }
        if ($GraphMethod -in 'POST', 'PATCH') {
            $Body       = & $ReadField $Object 'body'
            $HasBody    = if ($Object -is [System.Collections.IDictionary]) { @($Object.Keys | Where-Object { [string]$_ -ieq 'body' }).Count -gt 0 } else { $null -ne $Object.PSObject.Properties['body'] }
            if (-not $HasBody) { $Body = $GraphBody }
            $Request.body = $Body
            $Request.headers = @{ 'Content-Type' = 'application/json' }
        }
        # Validate and freeze every payload before sending any request.
        $Json   = ConvertTo-Json -InputObject $Request -Depth 100 -Compress -WarningAction Stop -ErrorAction Stop
        $Pending.Add(@{ Id = $Id; Json = $Json; Attempts = 0 })
    }

    # Only batches that change data are gated. A declined batch sends nothing and every ID gets a WhatIf result
    if ($GraphMethod -ne 'GET' -and $Pending.Count -gt 0 -and -not $PSCmdlet.ShouldProcess("$($Pending.Count) objects at $GraphObject", "Send $GraphMethod batch requests")) {
        foreach ($Request in $Pending) {
            $Results[$Request.Id] = [PSCustomObject]@{
                Id      = $Request.Id; Success = $false; Status = 0; Message = 'WhatIf: the request was not sent'
                Body    = $null; Headers = $null; Attempts = 0; ResponseMissing = $false
            }
        }
        return $Results
    }
    [int]$RetryRound                                                = 0
    # Longest wait for a server-sent Retry-After: 5 minutes
    [double]$MaxRetryAfterMilliseconds                              = 300000

    while ($Pending.Count -gt 0) {
        [System.Collections.Generic.List[object]]$RetryUpdates  = [System.Collections.Generic.List[object]]::new()
        [double]$RetryDelay                                     = 0
        [int]$BatchIndex                                         = 0

        for ($i = 0; $i -lt $Pending.Count; $i += $GraphBatchSize) {
            if ($BatchIndex -gt 0 -and $GraphBatchIntervalMilliseconds -gt 0) { Start-Sleep -Milliseconds $GraphBatchIntervalMilliseconds }
            $BatchIndex++
            [System.Collections.Generic.List[object]]$Chunk = $Pending.GetRange($i, [Math]::Min($GraphBatchSize, $Pending.Count - $i))
            $ChunkById                                      = @{}
            foreach ($Request in $Chunk) {
                $Request.Attempts++
                $ChunkById[$Request.Id] = $Request
            }
            $BatchBody                                      = '{"requests":[' + (($Chunk | ForEach-Object { $_.Json }) -join ',') + ']}'
            Write-Verbose "Sending Graph batch with $($Chunk.Count) requests (retry round $RetryRound)."

            $BatchResponse                                  = $null
            try { $BatchResponse  = Invoke-MgGraphRequest -Method POST -Uri $BatchUri -Body $BatchBody -ContentType 'application/json' -OutputType PSObject -ErrorAction Stop -Verbose:$false }
            catch {
                $ErrorInfo          = & $GetErrorInfo $_
                [string]$BatchError = $ErrorInfo.Message
                $HttpResponse       = & $ReadField $_.Exception 'Response'
                $Headers            = & $ReadField $HttpResponse 'Headers'
                $Status             = $ErrorInfo.StatusCode
                $Retryable          = $Status -eq 0 -or $Status -in 408, 429, 500, 502, 503, 504
                Write-Warning "Graph batch failed (HTTP $Status): $BatchError"
                if ($Retryable) { $RetryDelay = [math]::Max($RetryDelay, $ErrorInfo.RetryAfterMilliseconds) }
                foreach ($Request in $Chunk) {
                    $Results[$Request.Id] = [PSCustomObject]@{
                        Id      = $Request.Id; Success = $false; Status = $Status; Message = "Batch request failed: $BatchError"
                        Body    = $null; Headers = $Headers; Attempts = $Request.Attempts; ResponseMissing = $false
                    }
                    if ($Retryable) { $RetryUpdates.Add($Request) }
                }
                continue
            }

            $ResponsesById                                  = @{}
            $Responses                                      = & $ReadField $BatchResponse 'responses'
            foreach ($Response in $Responses) {
                $RequestId  = [string](& $ReadField $Response 'id')
                if (-not $ChunkById.ContainsKey($RequestId)) { Write-Warning "Graph batch returned unknown response ID '$RequestId'."; continue }
                if ($ResponsesById.ContainsKey($RequestId)) { $ResponsesById[$RequestId] = $null } else { $ResponsesById[$RequestId] = $Response }
            }
            foreach ($Request in $Chunk) {
                $Response       = $ResponsesById[$Request.Id]
                $Status         = 0
                $ValidStatus    = [int]::TryParse([string](& $ReadField $Response   'status'), [ref]$Status) -and $Status -ge 100 -and $Status -le 599
                $Body           = & $ReadField                          $Response   'body'
                $Headers        = & $ReadField                          $Response   'headers'
                $ErrorBody      = & $ReadField                          $Body       'error'
                $ErrorMessage   = ((@((& $ReadField                     $ErrorBody  'code'), (& $ReadField $ErrorBody 'message')) | Where-Object { $_ }) -join ': ')
                $Success        = $ValidStatus -and ($Status -ge 200 -and $Status -le 299 -or
                    ($GraphTreatAlreadyExistsAsSuccess -and $GraphMethod -eq 'POST' -and $Status -eq 400 -and $ErrorMessage -imatch 'already exist') -or
                    ($GraphTreatNotFoundAsSuccess -and $GraphMethod -eq 'DELETE' -and $Status -eq 404))
                $Retryable      = -not $ValidStatus -or $Status -in 408, 429, 500, 502, 503, 504
                if (-not $ValidStatus) {
                    $Status     = 0
                    $Message    = 'Missing, duplicate or malformed response in Graph batch.'
                }
                else { $Message = "HTTP $Status $ErrorMessage".Trim() }
                $Results[$Request.Id] = [PSCustomObject]@{
                    Id      = $Request.Id; Success = $Success; Status = $Status; Message = $Message
                    Body    = $Body; Headers = $Headers; Attempts = $Request.Attempts; ResponseMissing = -not $ValidStatus
                }
                if (-not $Success -and $Retryable) {
                    $RetryDelay = [math]::Max($RetryDelay, (& $GetRetryAfter $Headers))
                    $RetryUpdates.Add($Request)
                }
            }
        }

        if ($RetryUpdates.Count -eq 0) { break }
        $RetryRound++
        if ($RetryRound -gt $GraphMaxRetry) {
            Write-Warning "$($RetryUpdates.Count) Graph requests still failing after $GraphMaxRetry retry rounds."
            break
        }
        # The wait is the larger of the server's Retry-After and the exponential backoff (max 60 seconds). A Retry-After above the cap is shortened, so a runbook never sleeps for hours
        if ($RetryDelay -gt $MaxRetryAfterMilliseconds) {
            Write-Warning "The server asked for a wait of $([math]::Ceiling($RetryDelay / 1000)) seconds, waiting at most $([math]::Ceiling($MaxRetryAfterMilliseconds / 1000)) seconds."
            $RetryDelay = $MaxRetryAfterMilliseconds
        }
        [double]$Backoff                                        = [math]::Min(60000, $GraphWaitTime * [math]::Pow(2, $RetryRound - 1))
        [int]$DelayMilliseconds                                 = [math]::Ceiling([math]::Max($RetryDelay, $Backoff))
        Write-Warning "Retrying $($RetryUpdates.Count) Graph requests in $DelayMilliseconds ms (retry round $RetryRound/$GraphMaxRetry)."
        Start-Sleep -Milliseconds $DelayMilliseconds
        $Pending                                                = $RetryUpdates
    }

    [double]$MemoryUsage                                            = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
    Write-Verbose "Function finished. $($Results.Count) results. Memory usage: $MemoryUsage MB"
    return $Results
}
function Invoke-ScriptReport {
<#
.SYNOPSIS
    A reporting function with dynamic action tracking that generates a summary and detailed report.
.DESCRIPTION
    Generates reports with Scope (Device, Run, Group or Test), DeviceId, Target, OldValue, NewValue, Action and Details.
    Device totals count unique Intune IDs and exclude run, group and test entries. Details are limited to 150 characters by AddReport.
    ActionSummary counts entries; ScopeSummary separates each scope. TotalProcessed and TotalDevices count unique devices.
    Detailed output preserves complete formatted lines in batches of at most 400 lines and 64 KiB of UTF-8 or UTF-16 text, whichever is larger.
    This payload cap leaves headroom below Azure Automation's documented 200 KB portal and 1 MiB stream limits; it cannot guarantee portal visibility or bound service serialization overhead.
    For complete results, export CSV/JSON to durable storage or retrieve full job stream records through the API. Files on an Automation sandbox's local disk are temporary.
    Compatible with PS 5.1-7.5 and Azure Automation.
    Initialize a hashtable and a small inline helper for the reporting function (Invoke-ScriptReport):
        [hashtable]$ReportResults = @{}
        [scriptblock]$addReport = {
            param($Target, $OldValue, $NewValue, $Action, $Details, $ReportDeviceId, $Scope = 'Device')
            if (-not $ReportResults.ContainsKey($Action)) {
                $ReportResults[$Action] = [System.Collections.ArrayList]::new()
            }
            $null = $ReportResults[$Action].Add([PSCustomObject]@{
                Target = $Target
                OldValue = $OldValue
                NewValue = $NewValue
                Action = $Action
                Details = $Details
                Scope = $Scope
                DeviceId = $ReportDeviceId
            })
        }
    Then use this to log report actions during processing:
        & $addReport -Target "Device001" -ReportDeviceId "{Intune ID}" -Action "Correct-PrimaryUser" -Details "Primary user matches the selected candidate. No changes needed."
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 2.3

    Version History:
    1.0 - Initial version
    2.0 - Added dynamic reporting object with dynamic action counters
    2.1 - renamed parameter ActionName to ReportTitle for clarity
    2.2 - Added %% to avoid formatting issues with percentage values
    2.3 - Syntax and formatting improvements
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, HelpMessage = "Description of the action performed by the script")]
        [string]$ReportTitle        = "Script Execution Report",

        [Parameter(Mandatory = $true, HelpMessage = "Hashtable of ArrayLists grouped by Action containing report entries")]
        [hashtable]$ReportResults,

        [Parameter(Mandatory = $true, HelpMessage = "Start time of the report execution")]
        [datetime]$ReportStartTime,

        [Parameter(Mandatory = $false, HelpMessage = "Include detailed per-object results in console output")]
        [bool]$ReportDetailed       = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Save report to disk in JSON/CSV format")]
        [bool]$ReportToDisk         = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Directory path where report files will be saved")]
        [ValidateScript({Test-Path $_ -IsValid})]
        [string]$ReportToDiskPath   = "$env:TEMP\Reports",

        [Parameter(Mandatory = $false, HelpMessage = "Format for report export (JSON or CSV)")]
        [ValidateSet('JSON', 'CSV')]
        [string]$ReportFormat       = 'CSV'
    )

    Begin {
        Write-Verbose "Starting report generation"
        [datetime]$ReportEndTime    = [DateTime]::Now
    }

    Process {
        try {
            # Calculate duration
            [timespan]$Duration                                                 = $ReportEndTime - $ReportStartTime
            [string]$DurationFormatted                                          = $Duration.ToString("hh\:mm\:ss")

            # Cache sorted action keys
            [array]$SortedActions                                               = @($ReportResults.Keys | Sort-Object)

            # Build action summary and count total objects
            [int]$TotalObjects                                                  = 0
            [System.Collections.Specialized.OrderedDictionary]$ActionSummary    = [ordered]@{}
            [System.Collections.Specialized.OrderedDictionary]$ScopeSummary = [ordered]@{ Device = [ordered]@{}; Run = [ordered]@{}; Group = [ordered]@{}; Test = [ordered]@{} }
            [System.Collections.Generic.HashSet[string]]$DeviceIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($Action in $SortedActions) {
                [int]$Count = $ReportResults[$Action].Count
                $ActionSummary[$Action] = $Count
                $TotalObjects += $Count
                foreach ($Entry in $ReportResults[$Action]) {
                    if (-not $ScopeSummary.Contains($Entry.Scope)) { throw "Invalid report scope '$($Entry.Scope)'." }
                    if (-not $ScopeSummary[$Entry.Scope].Contains($Action)) { $ScopeSummary[$Entry.Scope][$Action] = 0 }
                    $ScopeSummary[$Entry.Scope][$Action]++
                    if ($Entry.Scope -eq 'Device') {
                        if ([string]::IsNullOrWhiteSpace($Entry.DeviceId)) { throw "Device report entry '$($Entry.Target)' has no Intune device ID." }
                        [void]$DeviceIds.Add($Entry.DeviceId)
                    }
                }
            }
            # Output detailed report if requested
            if ($ReportDetailed -and $TotalObjects -gt 0) {
                # Flatten all entries from all action groups into a single array
                [System.Collections.ArrayList]$AllEntries   = [System.Collections.ArrayList]::new($TotalObjects)
                foreach ($Action in $SortedActions) { [void]$AllEntries.AddRange(@($ReportResults[$Action])) }
                # Format once, then batch complete lines by encoded size
                [array]$SortedEntries                       = @($AllEntries | Sort-Object -Property Scope, Action, Target)
                [int]$OldValueWidth                         = [math]::Max(40, ($SortedEntries | ForEach-Object { ("|$($_.OldValue)").Length } | Measure-Object -Maximum).Maximum)
                [int]$NewValueWidth                         = [math]::Max(40, ($SortedEntries | ForEach-Object { ("|$($_.NewValue)").Length } | Measure-Object -Maximum).Maximum)
                [int]$TableWidth                            = 8 + 25 + $OldValueWidth + $NewValueWidth + 41 + 151 + 20
                [object]$TableOutput                        = $SortedEntries | Format-Table -Property `
                    @{Name='Scope';     Expression={"$($_.Scope)"};      Width=8;   Alignment='Left'},
                    @{Name='|Target';    Expression={"|$($_.Target)"};     Width=25;  Alignment='Left'},
                    @{Name='|OldValue';  Expression={"|$($_.OldValue)"};   Width=$OldValueWidth; Alignment='Left'},
                    @{Name='|NewValue';  Expression={"|$($_.NewValue)"};   Width=$NewValueWidth; Alignment='Left'},
                    @{Name='|Action';    Expression={"|$($_.Action)"};     Width=41;  Alignment='Left'},
                    @{Name='|Details';   Expression={"|$($_.Details)"};    Width=151; Alignment='Left'} -Wrap
                [string[]]$Lines = $TableOutput | Out-String -Stream -Width $TableWidth
                [int]$MaxChunkLines = 400
                [int]$MaxChunkBytes = 64 * 1024
                [System.Collections.Generic.List[string]]$ChunkLines = [System.Collections.Generic.List[string]]::new($MaxChunkLines)
                [int]$ChunkUtf8Bytes = 0
                [int]$ChunkUtf16Bytes = 0
                [int]$ChunkCount = 0
                foreach ($Line in $Lines) {
                    [int]$LineUtf8Bytes = [System.Text.Encoding]::UTF8.GetByteCount($Line)
                    [int]$LineUtf16Bytes = [System.Text.Encoding]::Unicode.GetByteCount($Line)
                    if ([math]::Max($LineUtf8Bytes, $LineUtf16Bytes) -gt $MaxChunkBytes) { throw 'A formatted report line exceeds the 64 KiB output payload limit.' }
                    if ($ChunkLines.Count -gt 0 -and (
                        $ChunkLines.Count -ge $MaxChunkLines -or
                        $ChunkUtf8Bytes + 2 + $LineUtf8Bytes -gt $MaxChunkBytes -or
                        $ChunkUtf16Bytes + 4 + $LineUtf16Bytes -gt $MaxChunkBytes
                    )) {
                        Write-Output ($ChunkLines -join "`r`n")
                        $ChunkCount++
                        $ChunkLines.Clear()
                        $ChunkUtf8Bytes = 0
                        $ChunkUtf16Bytes = 0
                    }
                    if ($ChunkLines.Count -gt 0) { $ChunkUtf8Bytes += 2; $ChunkUtf16Bytes += 4 }
                    $ChunkLines.Add($Line)
                    $ChunkUtf8Bytes += $LineUtf8Bytes
                    $ChunkUtf16Bytes += $LineUtf16Bytes
                }
                if ($ChunkLines.Count -gt 0) {
                    Write-Output ($ChunkLines -join "`r`n")
                    $ChunkCount++
                }
                Write-Output "Detailed report emitted: $TotalObjects entries in $ChunkCount output chunks (maximum 64 KiB text payload each)."
            }
            #Output summary report
            Write-Output "═══════════════════════════════════════════════════════════"
            Write-Output "  $ReportTitle"
            Write-Output "═══════════════════════════════════════════════════════════"
            Write-Output    "  Start:   $($ReportStartTime.ToString('yyyy-MM-dd HH:mm:ss'))"
            Write-Output    "  End: $($ReportEndTime.ToString('yyyy-MM-dd HH:mm:ss'))"
            Write-Output    "  Duration: $DurationFormatted"
            Write-Output    "───────────────────────────────────────────────────────────"
            Write-Output    "  Summary"

            foreach ($Scope in $ScopeSummary.Keys) {
                [int]$ScopeTotal = 0
                foreach ($Count in $ScopeSummary[$Scope].Values) { $ScopeTotal += $Count }
                if ($ScopeTotal -eq 0) { continue }
                Write-Output "  $Scope results"
                foreach ($Action in $ScopeSummary[$Scope].Keys) {
                    [int]$Count = $ScopeSummary[$Scope][$Action]
                    [double]$Percentage = [math]::Round(100.0 * $Count / $ScopeTotal, 1)
                    Write-Output (" {0,-42}: {1,6} ({2,5}%)" -f $Action, $Count, $Percentage)
                }
                Write-Output (" {0,-42}: {1,6}" -f "Total $Scope entries", $ScopeTotal)
            }
            Write-Output (" {0,-42}: {1,6}" -f 'Total devices (unique Intune IDs)', $DeviceIds.Count)
            Write-Output (" {0,-42}: {1,6}" -f 'Total report entries (all scopes)', $TotalObjects)
            Write-Output "═══════════════════════════════════════════════════════════"

            if ($ReportToDisk) {
                # Ensure directory exists or create it
                if (-not (Test-Path $ReportToDiskPath)) {
                    try {New-Item -ItemType Directory -Path $ReportToDiskPath -Force -ErrorAction Stop | Out-Null}
                    catch {
                        $_.Exception.Data['ReportExportFailed'] = $true
                        Write-Warning "Failed to create report directory '$ReportToDiskPath': $($_.Exception.Message)"
                        Write-Warning "Report will not be saved to disk."
                        throw
                    }
                }
                # Build base filename
                [string]$Timestamp      = $ReportEndTime.ToString('yyyyMMdd_HHmmss')
                [string]$CleanAction    = $ReportTitle -replace '[^\w\-]', '_'
                [string]$BaseFileName   = "Report_$($CleanAction)_$Timestamp"

                # Save report based on format parameter
                if ($ReportFormat -eq 'JSON') {
                    # Flatten results for JSON export
                    $AllResults = [System.Collections.ArrayList]::new()
                    foreach ($List in $ReportResults.Values) { [void]$AllResults.AddRange($List) }

                    # Build report object
                    $ReportData = [PSCustomObject]@{
                        ReportTitle     = $ReportTitle
                        StartTime       = $ReportStartTime.ToString('yyyy-MM-dd HH:mm:ss')
                        EndTime         = $ReportEndTime.ToString('yyyy-MM-dd HH:mm:ss')
                        Duration        = $DurationFormatted
                        TotalProcessed  = $DeviceIds.Count
                        TotalDevices    = $DeviceIds.Count
                        TotalEntries    = $TotalObjects
                        ActionSummary   = $ActionSummary
                        ScopeSummary    = $ScopeSummary
                        DetailedResults = $AllResults
                    }

                    # Save as JSON
                    try {
                        $ReportToDiskPath   = Join-Path $ReportToDiskPath "$BaseFileName.json"
                        $ReportData | ConvertTo-Json -Depth 10 -Compress:$false | Out-File -FilePath $ReportToDiskPath -Force -Encoding utf8 -ErrorAction Stop
                        Write-Output "Report saved: $ReportToDiskPath"
                    }
                    catch { $_.Exception.Data['ReportExportFailed'] = $true; Write-Warning "Failed to save JSON report: $($_.Exception.Message)"; throw }
                }
                else {
                    # Save as CSV
                    if ($ReportResults.Count -gt 0) {
                        # Flatten results for CSV export
                        $AllResults = [System.Collections.ArrayList]::new()
                        foreach ($List in $ReportResults.Values) { [void]$AllResults.AddRange($List) }

                        try {
                            $ReportToDiskPath   = Join-Path $ReportToDiskPath "$BaseFileName.csv"
                            $AllResults | Export-Csv -Path $ReportToDiskPath -NoTypeInformation -Force -Encoding UTF8 -ErrorAction Stop
                            Write-Output "Report saved: $ReportToDiskPath"
                        }
                        catch { $_.Exception.Data['ReportExportFailed'] = $true; Write-Warning "Failed to save CSV report: $($_.Exception.Message)"; throw }
                    }
                    else { Write-Warning "No results to save in CSV format." }
                }
            }
            Write-Verbose "Report completed successfully"
        }
        catch {
            Write-Error "Failed to generate report: $($_.Exception.Message)" -ErrorAction Continue
            throw
        }
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
# ==========> Log Analytics: token, workspace, query and candidate lookup (Stage 6) <==================================
function Get-AzureTokenRest {
    <#
.SYNOPSIS
    Acquires an OAuth2 access token for an Azure resource (default Log Analytics) using only Invoke-RestMethod and .NET.
.DESCRIPTION
    Replaces Az.Accounts for Log Analytics/ARM access so the script never loads Az, and therefore never loads a second authentication library that conflicts with Microsoft.Graph
    Mirrors the auth-method resolution of Invoke-ConnectMgGraph (ClientSecret/Certificate/ManagedIdentity/Interactive).
    Interactive refresh tokens are cached in script scope so one sign-in covers both ARM and Log Analytics.
    The Certificate method signs its own RS256 client assertion with .NET, so no Az or MSAL module is needed.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.1

    Version History:
    1.0 - Initial version
    1.1 - 2026-12-18 - Throws when app-only credentials lack AuthClientId or AuthTenantId, like Invoke-ConnectMgGraph 3.1
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $false, HelpMessage = "Resource to request a token for. Default is Log Analytics.")]
        [string]$AuthResource       = 'https://api.loganalytics.io',

        [Parameter(Mandatory = $false, HelpMessage = "Tenant ID for app-only authentication or a specific target tenant")]
        [string]$AuthTenantId,

        [Parameter(Mandatory = $false, HelpMessage = "Application (client) ID for app-only authentication, interactive public client, or a user-assigned managed identity")]
        [string]$AuthClientId,

        [Parameter(Mandatory = $false, HelpMessage = "Client secret for app-only authentication")]
        [object]$AuthClientSecret,

        [Parameter(Mandatory = $false, HelpMessage = "Certificate subject name for certificate-based authentication")]
        [string]$AuthCertName,

        [Parameter(Mandatory = $false, HelpMessage = "Certificate thumbprint for certificate-based authentication")]
        [string]$AuthCertThumbprint,

        [Parameter(Mandatory = $false, HelpMessage = "Path to the certificate file (.pfx) for certificate-based authentication")]
        [string]$AuthCertPath,

        [Parameter(Mandatory = $false, HelpMessage = "Password for the certificate file when the certificate is password-protected")]
        [SecureString]$AuthCertPassword,

        [Parameter(Mandatory = $false, HelpMessage = "Use device code flow for interactive sign-in instead of the localhost loopback flow")]
        [switch]$AuthUseDeviceCode,

        [Parameter(Mandatory = $false, HelpMessage = "Optional UPN to pre-fill in the interactive sign-in page")]
        [string]$AuthLoginHint,

        [Parameter(Mandatory = $false, HelpMessage = "Microsoft Entra cloud environment (Global, USGov, USGovDoD, China, Germany)")]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China', 'Germany')]
        [string]$AuthEnvironment    = 'Global'
    )

    $ErrorActionPreference              = 'Stop'
    # Well-known public client used by Az PowerShell for interactive sign-in (pre-consented for ARM and Log Analytics)
    [string]$AzurePowerShellClientId    = '1950a258-227b-4e31-a9cf-717495945fc2'

    [string]$AuthorityHost              = switch ($AuthEnvironment) {
        'Global'    { 'login.microsoftonline.com' }
        'USGov'     { 'login.microsoftonline.us' }
        'USGovDoD'  { 'login.microsoftonline.us' }
        'China'     { 'login.partner.microsoftonline.cn' }
        'Germany'   { throw 'REST token requests are not supported in the retired Azure Germany cloud.' }
    }
    # Base64Url without padding, used by the certificate client assertion and the PKCE challenge
    [scriptblock]$ToBase64Url           = { param([byte[]]$Bytes) [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    [string]$TenantSegment              = if ([string]::IsNullOrWhiteSpace($AuthTenantId)) { 'organizations' } else { $AuthTenantId }
    [string]$TokenEndpoint              = "https://$AuthorityHost/$TenantSegment/oauth2/v2.0/token"
    [string]$AuthResource               = $AuthResource.TrimEnd('/')
    [string]$Scope                      = "$AuthResource/.default"

    $hasClientId                        = -not [string]::IsNullOrWhiteSpace($AuthClientId)
    $hasTenantId                        = -not [string]::IsNullOrWhiteSpace($AuthTenantId)
    $hasClientSecret                    = $false
    if ($null -ne $AuthClientSecret) {
        if ($AuthClientSecret -is [SecureString]) { $hasClientSecret = ($AuthClientSecret.Length -gt 0) } elseif ($AuthClientSecret -is [string]) { $hasClientSecret = -not [string]::IsNullOrWhiteSpace($AuthClientSecret) } else { $hasClientSecret = $true }
    }
    $hasCertInput                       = -not [string]::IsNullOrWhiteSpace($AuthCertThumbprint) -or
    -not [string]::IsNullOrWhiteSpace($AuthCertName) -or
    -not [string]::IsNullOrWhiteSpace($AuthCertPath)
    $hasManagedIdentity                 = ((-not [string]::IsNullOrWhiteSpace($env:IDENTITY_ENDPOINT) -and -not [string]::IsNullOrWhiteSpace($env:IDENTITY_HEADER)) -or
        -not [string]::IsNullOrWhiteSpace($env:MSI_ENDPOINT))

    if (($hasClientSecret -or $hasCertInput) -and -not ($hasClientId -and $hasTenantId)) { throw 'App-only credentials require both AuthClientId and AuthTenantId.' }
    $authMethod                         = if ($hasClientSecret -and $hasClientId -and $hasTenantId) { 'ClientSecret' } elseif ($hasCertInput -and $hasClientId -and $hasTenantId) { 'Certificate' } elseif ($hasManagedIdentity) { 'ManagedIdentity' } else { 'Interactive' }

    Write-Verbose "Get-AzureTokenRest using auth method: $authMethod (resource: $AuthResource)"

    switch ($authMethod) {
        'ManagedIdentity' {
            if (-not [string]::IsNullOrWhiteSpace($env:IDENTITY_ENDPOINT) -and -not [string]::IsNullOrWhiteSpace($env:IDENTITY_HEADER)) {
                [hashtable]$MiHeaders   = @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER; Metadata = 'True' }
                # Azure Automation expects a form POST, while App Service/Functions expect GET with query string. Try both.
                [hashtable]$MiBody      = @{ resource = $AuthResource }
                if ($hasClientId) { $MiBody['client_id'] = $AuthClientId }
                try { $MiResponse = Invoke-RestMethod -Method Post -Uri $env:IDENTITY_ENDPOINT -Headers $MiHeaders -ContentType 'application/x-www-form-urlencoded' -Body $MiBody -ErrorAction Stop }
                catch {
                    Write-Verbose "Managed identity POST failed, retrying with GET: $($_.Exception.Message)"
                    [string]$MiUri  = "$($env:IDENTITY_ENDPOINT)?api-version=2019-08-01&resource=$([uri]::EscapeDataString($AuthResource))"
                    if ($hasClientId) { $MiUri += "&client_id=$([uri]::EscapeDataString($AuthClientId))" }
                    $MiResponse     = Invoke-RestMethod -Method Get -Uri $MiUri -Headers $MiHeaders -ErrorAction Stop
                }
            }
            else {
                [string]$MiUri  = "$($env:MSI_ENDPOINT)?api-version=2017-09-01&resource=$([uri]::EscapeDataString($AuthResource))"
                if ($hasClientId) { $MiUri += "&clientid=$([uri]::EscapeDataString($AuthClientId))" }
                $MiResponse = Invoke-RestMethod -Method Get -Uri $MiUri -Headers @{ Secret = $env:MSI_SECRET } -ErrorAction Stop
            }
            if (-not $MiResponse.access_token) { throw "Managed identity endpoint returned no access token for '$AuthResource'." }
            return [string]$MiResponse.access_token
        }

        'ClientSecret' {
            [string]$PlainSecret    = if ($AuthClientSecret -is [SecureString]) { [System.Net.NetworkCredential]::new('', $AuthClientSecret).Password } else { [string]$AuthClientSecret }
            [hashtable]$Body    = @{
                grant_type      = 'client_credentials'
                client_id       = $AuthClientId
                client_secret   = $PlainSecret
                scope           = $Scope
            }
            $TokenResponse          = Invoke-RestMethod -Method Post -Uri $TokenEndpoint -Body $Body -ErrorAction Stop
            return [string]$TokenResponse.access_token
        }

        'Certificate' {
            [System.Security.Cryptography.X509Certificates.X509Certificate2]$Cert   = $null
            if ($AuthCertThumbprint) { $Cert   = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $AuthCertThumbprint } | Select-Object -First 1 }
            elseif ($AuthCertName) { $Cert   = Get-ChildItem -Path Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "*$AuthCertName*" } | Sort-Object NotAfter -Descending | Select-Object -First 1 }
            elseif ($AuthCertPath) {
                if (-not (Test-Path -Path $AuthCertPath)) { throw "Certificate file not found: $AuthCertPath" }
                [string]$PlainCertPassword                                                      = if ($AuthCertPassword) { [System.Net.NetworkCredential]::new('', $AuthCertPassword).Password } else { $null }
                [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]$KeyFlags    = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet
                if ('System.Security.Cryptography.X509Certificates.X509CertificateLoader' -as [type]) { $Cert   = [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12FromFile($AuthCertPath, $PlainCertPassword, $KeyFlags) } else { $Cert   = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($AuthCertPath, $PlainCertPassword, $KeyFlags) }
            }
            if (-not $Cert) { throw 'No certificate found or specified. Use AuthCertThumbprint, AuthCertName, or AuthCertPath.' }
            if (-not $Cert.HasPrivateKey) { throw "Certificate '$($Cert.Thumbprint)' does not contain a private key, which is required for authentication." }

            # Sign a short-lived RS256 client assertion with the certificate. x5t is the Base64Url SHA-1 thumbprint
            $Rsa                                                                    = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
            if (-not $Rsa) { throw "Certificate '$($Cert.Thumbprint)' does not expose an RSA private key required to sign the client assertion." }
            [long]$UnixNow                                                          = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            [string]$JwtHeader  = ConvertTo-Json -Compress -InputObject @{ alg = 'RS256'; typ = 'JWT'; x5t = (& $ToBase64Url $Cert.GetCertHash()) }
            [string]$JwtPayload = ConvertTo-Json -Compress -InputObject @{ aud = $TokenEndpoint; iss = $AuthClientId; sub = $AuthClientId; jti = [guid]::NewGuid().ToString(); nbf = $UnixNow; exp = $UnixNow + 300 }
            [string]$UnsignedToken                                                  = "$(& $ToBase64Url ([Text.Encoding]::UTF8.GetBytes($JwtHeader))).$(& $ToBase64Url ([Text.Encoding]::UTF8.GetBytes($JwtPayload)))"
            [byte[]]$Signature                                                      = $Rsa.SignData([Text.Encoding]::UTF8.GetBytes($UnsignedToken), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            [string]$ClientAssertion                                                = "$UnsignedToken.$(& $ToBase64Url $Signature)"
            [hashtable]$Body                                                        = @{
                grant_type              = 'client_credentials'
                client_id               = $AuthClientId
                client_assertion_type   = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
                client_assertion        = $ClientAssertion
                scope                   = $Scope
            }
            $TokenResponse                                                          = Invoke-RestMethod -Method Post -Uri $TokenEndpoint -Body $Body -ErrorAction Stop
            return [string]$TokenResponse.access_token
        }

        'Interactive' {
            [string]$PublicClientId = if ($hasClientId) { $AuthClientId } else { $AzurePowerShellClientId }
            [string]$CacheKey       = "$PublicClientId|$TenantSegment|$AuthorityHost"
            if (-not (Get-Variable -Name 'RestRefreshTokenCache' -Scope Script -ErrorAction SilentlyContinue)) { $script:RestRefreshTokenCache   = @{} }

            # Reuse a cached refresh token (Entra refresh tokens are valid for other resources for the same client)
            if ($script:RestRefreshTokenCache.ContainsKey($CacheKey)) {
                try {
                    $TokenResponse  = Invoke-RestMethod -Method Post -Uri $TokenEndpoint -Body @{
                        grant_type      = 'refresh_token'
                        client_id       = $PublicClientId
                        refresh_token   = $script:RestRefreshTokenCache[$CacheKey]
                        scope           = "$Scope offline_access"
                    } -ErrorAction Stop
                    if ($TokenResponse.PSObject.Properties['refresh_token'] -and $TokenResponse.refresh_token) { $script:RestRefreshTokenCache[$CacheKey] = $TokenResponse.refresh_token }
                    Write-Verbose "Acquired token for $AuthResource silently using cached refresh token"
                    return [string]$TokenResponse.access_token
                }
                catch {
                    Write-Verbose "Silent token refresh failed, falling back to interactive sign-in: $($_.Exception.Message)"
                    $null   = $script:RestRefreshTokenCache.Remove($CacheKey)
                }
            }

            $TokenResponse          = $null
            if ($AuthUseDeviceCode) {
                [string]$DeviceCodeEndpoint = "https://$AuthorityHost/$TenantSegment/oauth2/v2.0/devicecode"
                $DeviceCodeResponse         = Invoke-RestMethod -Method Post -Uri $DeviceCodeEndpoint -Body @{ client_id = $PublicClientId; scope = "$Scope offline_access" } -ErrorAction Stop
                Write-Warning $DeviceCodeResponse.message
                [datetime]$DeviceCodeExpiry = (Get-Date).AddSeconds([int]$DeviceCodeResponse.expires_in)
                [int]$PollInterval          = [int]$DeviceCodeResponse.interval
                while (-not $TokenResponse -and (Get-Date) -lt $DeviceCodeExpiry) {
                    Start-Sleep -Seconds $PollInterval
                    try {
                        $TokenResponse  = Invoke-RestMethod -Method Post -Uri $TokenEndpoint -Body @{
                            grant_type  = 'urn:ietf:params:oauth:grant-type:device_code'
                            client_id   = $PublicClientId
                            device_code = $DeviceCodeResponse.device_code
                        } -ErrorAction Stop
                    }
                    catch {
                        [string]$DeviceCodeError    = ''
                        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
                            $ErrorJson  = $_.ErrorDetails.Message | ConvertFrom-Json -ErrorAction SilentlyContinue
                            if ($ErrorJson -and $ErrorJson.PSObject.Properties['error']) { $DeviceCodeError = [string]$ErrorJson.error }
                        }
                        if ($DeviceCodeError -eq 'authorization_pending') { continue }
                        if ($DeviceCodeError -eq 'slow_down') { $PollInterval += 5; continue }
                        throw
                    }
                }
                if (-not $TokenResponse) { throw 'Device code flow timed out waiting for the user to authenticate.' }
            }
            else {
                # Loopback (localhost) authorization-code + PKCE flow - opens the default browser for sign-in.
                [byte[]]$VerifierBytes      = New-Object byte[] 32
                $Rng                        = [System.Security.Cryptography.RandomNumberGenerator]::Create()
                try { $Rng.GetBytes($VerifierBytes) } finally { $Rng.Dispose() }
                [string]$CodeVerifier       = & $ToBase64Url $VerifierBytes
                $Sha256                     = [System.Security.Cryptography.SHA256]::Create()
                try { [byte[]]$ChallengeHash = $Sha256.ComputeHash([Text.Encoding]::ASCII.GetBytes($CodeVerifier)) } finally { $Sha256.Dispose() }
                [string]$CodeChallenge      = & $ToBase64Url $ChallengeHash

                $Listener                   = [System.Net.HttpListener]::new()
                [int]$LoopbackPort          = Get-Random -Minimum 49215 -Maximum 49999
                [string]$RedirectUri        = "http://localhost:$LoopbackPort/"
                $Listener.Prefixes.Add($RedirectUri)
                try { $Listener.Start() }
                catch { throw "Failed to start localhost listener on $RedirectUri for interactive sign-in (use -AuthUseDeviceCode instead): $($_.Exception.Message)" }

                [string]$State              = [guid]::NewGuid().ToString('N')
                [string]$AuthorizeEndpoint  = "https://$AuthorityHost/$TenantSegment/oauth2/v2.0/authorize"
                [string]$AuthorizeUrl       = "$AuthorizeEndpoint`?client_id=$([uri]::EscapeDataString($PublicClientId))" +
                "&response_type=code&redirect_uri=$([uri]::EscapeDataString($RedirectUri))" +
                "&response_mode=query&scope=$([uri]::EscapeDataString("$Scope offline_access"))" +
                "&state=$State&code_challenge=$CodeChallenge&code_challenge_method=S256"
                if (-not [string]::IsNullOrWhiteSpace($AuthLoginHint)) { $AuthorizeUrl += "&login_hint=$([uri]::EscapeDataString($AuthLoginHint))" }

                Write-Verbose "Opening browser for interactive Azure sign-in (resource: $AuthResource)"
                $null                       = Start-Process $AuthorizeUrl

                try {
                    $ContextTask                                                        = $Listener.GetContextAsync()
                    if (-not $ContextTask.Wait(300000)) { throw 'Timed out waiting for the interactive sign-in redirect (5 minutes).' }
                    $HttpContext                                                        = $ContextTask.Result
                    [System.Collections.Specialized.NameValueCollection]$QueryParams    = $HttpContext.Request.QueryString
                    [string]$ResponseBody                                               = if ($QueryParams['error']) { "<html><body>Sign-in failed: $([System.Net.WebUtility]::HtmlEncode($QueryParams['error_description']))</body></html>" } else { '<html><body>Sign-in complete. You can close this window.</body></html>' }
                    [byte[]]$ResponseBytes                                              = [Text.Encoding]::UTF8.GetBytes($ResponseBody)
                    $HttpContext.Response.ContentLength64 = $ResponseBytes.Length
                    $HttpContext.Response.OutputStream.Write($ResponseBytes, 0, $ResponseBytes.Length)
                    $HttpContext.Response.OutputStream.Close()

                    if ($QueryParams['error']) { throw "Interactive sign-in failed: $($QueryParams['error']) - $($QueryParams['error_description'])" }
                    if ($QueryParams['state'] -ne $State) { throw 'Interactive sign-in failed: state mismatch (possible CSRF), aborting.' }
                    [string]$AuthCode                                                   = $QueryParams['code']
                    if (-not $AuthCode) { throw 'Interactive sign-in failed: no authorization code was returned.' }
                }
                finally {
                    $Listener.Stop()
                    $Listener.Close()
                }

                $TokenResponse      = Invoke-RestMethod -Method Post -Uri $TokenEndpoint -Body @{
                    grant_type      = 'authorization_code'
                    client_id       = $PublicClientId
                    code            = $AuthCode
                    redirect_uri    = $RedirectUri
                    code_verifier   = $CodeVerifier
                    scope           = "$Scope offline_access"
                } -ErrorAction Stop
            }

            if ($TokenResponse.PSObject.Properties['refresh_token'] -and $TokenResponse.refresh_token) { $script:RestRefreshTokenCache[$CacheKey] = $TokenResponse.refresh_token }
            return [string]$TokenResponse.access_token
        }
    }
}
function Get-LogAnalyticsConnection {
<#
.SYNOPSIS
    Gets the access token, endpoint and workspace ID that Invoke-LogAnalyticsQueryRest needs, with REST only (no Az module).
.DESCRIPTION
    Requests the Log Analytics token with Get-AzureTokenRest and the same authentication parameters as the Graph sign-in.
    The tenant and account fall back to the current Microsoft Graph context, so an interactive sign-in stays on the same tenant.
    The identity needs Log Analytics Reader (or Reader) on the workspace to query it.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.2

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true,  HelpMessage = "Authentication parameters (AuthTenantId, AuthClientId, AuthClientSecret, AuthCertThumbprint, AuthCertName, AuthCertPath, AuthCertPassword) used for the Graph sign-in")]
        [hashtable]$LogAnalyticsConAuthParams,

        [Parameter(Mandatory = $false, HelpMessage = "Microsoft Entra cloud environment (Global, USGov, USGovDoD, China, Germany). Default is Global")]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China', 'Germany')]
        [string]$LogAnalyticsConAuthEnv     = 'Global',

        [Parameter(Mandatory = $false, HelpMessage = "Use device code flow for an interactive sign-in. Default is false")]
        [bool]$LogAnalyticsConUseDeviceCode = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Log Analytics Workspace ID (CustomerId GUID). Default is empty, which fails with a clear message")]
        [string]$LogAnalyticsConWorkspaceID = ""
    )
    $ErrorActionPreference  = 'Stop'

    # Early exit: the workspace must be identified
    if ([string]::IsNullOrWhiteSpace($LogAnalyticsConWorkspaceID)) { throw "LogAnalyticsConWorkspaceID is required for the Log Analytics lookup. Set the script's LogAnalyticsWorkspaceId to use Log Analytics, or leave it empty to use Microsoft Graph." }

    # Build the token parameters from the Graph sign-in parameters. The current Graph context keeps the sign-in on the same tenant and account
    [hashtable]$TokenParams = @{ AuthEnvironment = $LogAnalyticsConAuthEnv }
    foreach ($Key in @('AuthTenantId', 'AuthClientId', 'AuthClientSecret', 'AuthCertThumbprint', 'AuthCertName', 'AuthCertPath', 'AuthCertPassword')) { if ($LogAnalyticsConAuthParams.ContainsKey($Key)) { $TokenParams[$Key] = $LogAnalyticsConAuthParams[$Key] } }
    if ($LogAnalyticsConUseDeviceCode) { $TokenParams['AuthUseDeviceCode'] = $true }
    try {
        $MgContext  = Get-MgContext -ErrorAction Stop
        if ($MgContext) {
            if (-not $TokenParams.ContainsKey('AuthTenantId') -and -not [string]::IsNullOrWhiteSpace($MgContext.TenantId)) { $TokenParams['AuthTenantId'] = [string]$MgContext.TenantId }
            if ([string]$MgContext.Account -match '@') { $TokenParams['AuthLoginHint'] = [string]$MgContext.Account }
        }
    }
    catch { Write-Verbose "The Microsoft Graph context could not be read, so no tenant or account hint is used: $($_.Exception.Message)" }

    # Endpoint is the query endpoint and Resource the token audience (app ID URI): they differ only in Global
    $Endpoints              = switch ($LogAnalyticsConAuthEnv) {
        'Global'    { [PSCustomObject]@{ LogAnalytics = 'https://api.loganalytics.azure.com';   LogAnalyticsResource = 'https://api.loganalytics.io' } }
        'USGov'     { [PSCustomObject]@{ LogAnalytics = 'https://api.loganalytics.us';          LogAnalyticsResource = 'https://api.loganalytics.us' } }
        'USGovDoD'  { [PSCustomObject]@{ LogAnalytics = 'https://api.loganalytics.us';          LogAnalyticsResource = 'https://api.loganalytics.us' } }
        'China'     { [PSCustomObject]@{ LogAnalytics = 'https://api.loganalytics.azure.cn';    LogAnalyticsResource = 'https://api.loganalytics.azure.cn' } }
        'Germany'   { throw 'Log Analytics lookup is not supported in the retired Azure Germany cloud.' }
    }
    try { $LogAnalyticsAccessToken = Get-AzureTokenRest @TokenParams -AuthResource $Endpoints.LogAnalyticsResource }
    catch { throw "Unable to get an access token for Log Analytics: $($_.Exception.Message)" }
    Write-Verbose "Got an access token for Log Analytics"

    return [PSCustomObject]@{
        WorkspaceId = $LogAnalyticsConWorkspaceID
        AccessToken = [string]$LogAnalyticsAccessToken
        Endpoint    = [string]$Endpoints.LogAnalytics
    }
}
function Invoke-LogAnalyticsQueryRest {
<#
.SYNOPSIS
    Runs a KQL query against a Log Analytics workspace with Invoke-RestMethod only (no Az module needed). The Log Analytics alternative to Invoke-MgGraphRequestSingle.
.DESCRIPTION
    Runs KQL with retry backoff, Retry-After, a row limit and optional streaming. Returns PSCustomObject rows in an ArrayList, expanding dynamic JSON columns.
    Accepts LogAnalyticsTimespan or a start/end range. Ranges are chunked by LogAnalyticsChunkDays and split down to 60 minutes on size or timeout limits.
    Unrecoverable chunks warn and return partial results unless LogAnalyticsFailOnIncompleteResult is set. Invalid queries, access failures and exhausted retries throw.
    LogAnalyticsPageProcessor receives each chunk without retaining all rows, and the function returns the processed row count.
    LogAnalyticsUseSearchApi selects /search for Basic or Auxiliary tables, billed per GB scanned.
    Requires a Log Analytics access token and workspace read access. Self-contained and compatible with PowerShell 5.1, PowerShell 7 and Azure Automation.
.EXAMPLE
    Invoke-LogAnalyticsQueryRest -LogAnalyticsWorkspaceId $WorkspaceId -LogAnalyticsQuery 'Heartbeat | summarize arg_max(TimeGenerated, *) by Computer' -LogAnalyticsTimespan 'PT1H' -LogAnalyticsAccessToken $Token -Verbose
    General query for the last hour, with verbose output of the request and the row count.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding(DefaultParameterSetName  = 'Timespan')]
    param(
        [Parameter(Mandatory = $true,  HelpMessage = "Log Analytics Workspace ID (CustomerId) to query")]
        [ValidateNotNullOrEmpty()]
        [string]$LogAnalyticsWorkspaceId,

        [Parameter(Mandatory = $true,  HelpMessage = "KQL query to run. Project the columns to the property names the caller expects")]
        [ValidateNotNullOrEmpty()]
        [string]$LogAnalyticsQuery,

        [Parameter(Mandatory = $true,  HelpMessage = "Access token for the Log Analytics API (audience https://api.loganalytics.io)")]
        [ValidateNotNullOrEmpty()]
        [string]$LogAnalyticsAccessToken,

        [Parameter(Mandatory = $false, ParameterSetName = 'Timespan', HelpMessage = "ISO8601 timespan for the query, e.g. 'P30D' or 'PT1H', or an interval 'start/end'. Default is blank (the time filter in the KQL)")]
        [string]$LogAnalyticsTimespan       = '',

        [Parameter(Mandatory = $true,  ParameterSetName = 'Range',  HelpMessage = "Start of the time range to query")]
        [datetime]$LogAnalyticsStartTime,

        [Parameter(Mandatory = $false, ParameterSetName = 'Range',  HelpMessage = "End of the time range to query. Default is now")]
        [datetime]$LogAnalyticsEndTime      = [datetime]::Now,

        [Parameter(Mandatory = $false, ParameterSetName = 'Range',  HelpMessage = "Split the time range in chunks of this many days, one request per chunk. Default is 0 (one request)")]
        [ValidateRange(0, 365)]
        [int]$LogAnalyticsChunkDays         = 0,

        [Parameter(Mandatory = $false, HelpMessage = "Log Analytics API endpoint (national clouds differ). Default is https://api.loganalytics.azure.com")]
        [ValidateNotNullOrEmpty()]
        [string]$LogAnalyticsEndpoint       = 'https://api.loganalytics.azure.com',

        [Parameter(Mandatory = $false, HelpMessage = "Maximum seconds to wait for the response of one request. Default is 600")]
        [ValidateRange(10, 3600)]
        [int]$LogAnalyticsTimeoutSec        = 600,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum number of rows to return, 0 is no limit. Stops when reached and ignores the rest. Default is 0")]
        [ValidateRange(0, 100000000)]
        [long]$LogAnalyticsMaxRows          = 0,

        [Parameter(Mandatory = $false, HelpMessage = "Expand columns of type dynamic from JSON text to objects. Default is true")]
        [bool]$LogAnalyticsExpandDynamic    = $true,

        [Parameter(Mandatory = $false, HelpMessage = "Delay in milliseconds before a throttled request is retried, doubled for every attempt. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$LogAnalyticsWaitTime          = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for a request that is throttled or fails with a temporary error. Default is 3")]
        [ValidateRange(1, 10)]
        [int]$LogAnalyticsMaxRetry          = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Streaming mode: Scriptblock that receives the rows of each chunk as an array. Chunks are processed as they arrive and the function returns the number of rows processed")]
        [scriptblock]$LogAnalyticsPageProcessor,

        [Parameter(Mandatory = $false, HelpMessage = "Streaming mode only: optionally force garbage collection after this many chunks. Default is 0 (disabled)")]
        [ValidateRange(0, 1000)]
        [int]$LogAnalyticsStreamGcInterval  = 0,

        [Parameter(Mandatory = $false, HelpMessage = "Throw instead of returning a partial result when a chunk exceeds the limits and can not be split further. Default is to warn and return what was retrieved")]
        [switch]$LogAnalyticsFailOnIncompleteResult,

        [Parameter(Mandatory = $false, HelpMessage = "Use the /search endpoint, required for tables on the Basic or Auxiliary plan. Billed per GB scanned")]
        [switch]$LogAnalyticsUseSearchApi
    )

    Begin {
        $GetErrorInfo                                       = {
            param([System.Management.Automation.ErrorRecord]$ErrorRecord)
            $Exception              = $ErrorRecord.Exception
            [string]$Message        = [string]$Exception.Message
            [int]$StatusCode        = 0
            [double]$RetryAfterMs   = 0
            $ResponseProperty       = $Exception.PSObject.Properties['Response']
            $HttpResponse           = if ($null -ne $ResponseProperty) { $ResponseProperty.Value } else { $null }
            if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $Message += ' ' + $ErrorRecord.ErrorDetails.Message }
            elseif ($null -ne $HttpResponse -and $null -ne $HttpResponse.PSObject.Methods['GetResponseStream']) {
                try {
                    $Reader = [System.IO.StreamReader]::new($HttpResponse.GetResponseStream())
                    try { $Message += ' ' + $Reader.ReadToEnd() } finally { $Reader.Dispose() }
                }
                catch { Write-Verbose "The error response body could not be read: $($_.Exception.Message)" }
            }
            if ($null -ne $HttpResponse) {
                if ($null -ne $HttpResponse.PSObject.Properties['StatusCode']) { $StatusCode = [int]$HttpResponse.StatusCode }
                $HeaderProperty = $HttpResponse.PSObject.Properties['Headers']
                if ($null -ne $HeaderProperty -and $null -ne $HeaderProperty.Value) {
                    [string]$RetryAfterText     = ''
                    if ($HeaderProperty.Value.GetType().Name -eq 'WebHeaderCollection') { $RetryAfterText = [string]$HeaderProperty.Value['Retry-After'] }
                    else {
                        $HeaderValues   = $null
                        if ($HeaderProperty.Value.TryGetValues('Retry-After', [ref]$HeaderValues)) { $RetryAfterText = [string]@($HeaderValues)[0] }
                    }
                    [double]$RetryAfterSeconds  = 0
                    if ([double]::TryParse($RetryAfterText, [System.Globalization.NumberStyles]::Float, [cultureinfo]::InvariantCulture, [ref]$RetryAfterSeconds)) { $RetryAfterMs = $RetryAfterSeconds * 1000 }
                }
            }
            elseif ($Message -match 'status code does not indicate success:\s*(\d{3})') { $StatusCode = [int]$Matches[1] }
            [bool]$IsThrottled      = [bool]($StatusCode -in 429, 503 -or $Message -match 'TooManyRequests|Too Many Requests|ServiceUnavailable|Service Unavailable')
            return [PSCustomObject]@{
                StatusCode      = $StatusCode
                Message         = $Message
                IsThrottled     = $IsThrottled
                IsLimit         = [bool]($Message -match $LimitPattern)
                IsRetryable     = [bool]($IsThrottled -or $StatusCode -ge 500 -or $StatusCode -eq 0)
                RetryAfterMs    = $RetryAfterMs
            }
        }
        # Expands the JSON text of one dynamic column for all rows of a chunk. The values are parsed in batches, which is much faster than one ConvertFrom-Json per value.
        $ExpandJsonColumn                                   = {
            param([object[]]$RawRows, [int]$ColumnIndex)
            [int]$RowCount                                      = $RawRows.Count
            $Parsed                                             = [object[]]::new($RowCount)
            [System.Collections.Generic.List[string]]$Batch     = [System.Collections.Generic.List[string]]::new()
            [System.Collections.Generic.List[int]]$Positions    = [System.Collections.Generic.List[int]]::new()
            [int]$BatchLength                                   = 0
            for ($r = 0; $r -le $RowCount; $r++) {
                if ($r -lt $RowCount) {
                    $Cell   = $RawRows[$r][$ColumnIndex]
                    if ($Cell -is [string] -and $Cell.Length -gt 1 -and ($Cell.StartsWith('{') -or $Cell.StartsWith('['))) {
                        $Batch.Add($Cell)
                        $Positions.Add($r)
                        $BatchLength += $Cell.Length
                    }
                    else { $Parsed[$r] = $Cell }
                }
                if ($Batch.Count -gt 0 -and ($r -eq $RowCount -or $BatchLength -ge $JsonBatchChars)) {
                    try {
                        $Items  = @((('{"v":[' + [string]::Join(',', $Batch) + ']}') | ConvertFrom-Json -ErrorAction Stop).v)
                        if ($Items.Count -ne $Batch.Count) { throw "Parsed $($Items.Count) of $($Batch.Count) values" }
                        for ($k = 0; $k -lt $Items.Count; $k++) { $Parsed[$Positions[$k]] = $Items[$k] }
                    }
                    catch {
                        # One invalid value fails the whole batch, so parse them one by one and keep an invalid value as text
                        Write-Verbose "Batch JSON expansion failed ($($_.Exception.Message)), expanding the values one by one"
                        for ($k = 0; $k -lt $Batch.Count; $k++) {
                            try { $Parsed[$Positions[$k]] = $Batch[$k] | ConvertFrom-Json -ErrorAction Stop }
                            catch { $Parsed[$Positions[$k]] = $Batch[$k] }
                        }
                    }
                    $Batch.Clear()
                    $Positions.Clear()
                    $BatchLength    = 0
                }
            }
            return , $Parsed
        }
        # Creates a work item with the timespan of a chunk. Start and End are $null when the caller gave a timespan
        $NewWorkItem                                        = {
            param($From, $To, [string]$SpanText)
            if ($null -ne $From) { $SpanText = $From.ToString($TimeFormat, [cultureinfo]::InvariantCulture) + '/' + $To.ToString($TimeFormat, [cultureinfo]::InvariantCulture) }
            return [PSCustomObject]@{ Start = $From; End = $To; Timespan = $SpanText }
        }

        # Initialize variables
        $ErrorActionPreference                              = 'Stop'
        [string]$LimitPattern                               = 'exceeded the internal limit|result set has exceeded|response size|too large|PartialError|maximum allowed|timeout|timed out|canceled|cancelled'
        [string]$TimeFormat                                 = "yyyy-MM-dd'T'HH:mm:ss'Z'"
        [int]$MinChunkMinutes                               = 60
        [int]$JsonBatchChars                                = 2000000
        [bool]$StreamMode                                   = $null -ne $LogAnalyticsPageProcessor
        [long]$ProcessedCount                               = 0
        [long]$ChunksDone                                   = 0
        [bool]$RowLimitReached                              = $false
        [System.Collections.ArrayList]$PsobjectResults      = [System.Collections.ArrayList]::new()
        [System.Collections.Generic.List[object]]$WorkItems = [System.Collections.Generic.List[object]]::new()
        [string]$Path                                       = if ($LogAnalyticsUseSearchApi) { 'search' } else { 'query' }
        [string]$BaseUri                                    = "$($LogAnalyticsEndpoint.TrimEnd('/'))/v1/workspaces/$LogAnalyticsWorkspaceId/$Path"
        [hashtable]$Headers                                 = @{
            Authorization                                   = "Bearer $LogAnalyticsAccessToken"
            Prefer                                          = "wait=$([Math]::Min($LogAnalyticsTimeoutSec, 600))"
        }

        # Build the work items, one request per item. A range is split in chunks, whole seconds in UTC
        if ($PSCmdlet.ParameterSetName -eq 'Range') {
            [datetime]$RangeStart   = $LogAnalyticsStartTime.ToUniversalTime()
            [datetime]$RangeEnd     = $LogAnalyticsEndTime.ToUniversalTime()
            $RangeStart             = $RangeStart.AddTicks(-($RangeStart.Ticks % [TimeSpan]::TicksPerSecond))
            $RangeEnd               = $RangeEnd.AddTicks(-($RangeEnd.Ticks % [TimeSpan]::TicksPerSecond))
            # Early exit: an empty or negative range can not be queried
            if ($RangeEnd -le $RangeStart) { throw "LogAnalyticsEndTime $RangeEnd must be later than LogAnalyticsStartTime $RangeStart" }
            [datetime]$ChunkStart   = $RangeStart
            while ($ChunkStart -lt $RangeEnd) {
                [datetime]$ChunkEnd = $RangeEnd
                if ($LogAnalyticsChunkDays -gt 0 -and $ChunkStart.AddDays($LogAnalyticsChunkDays) -lt $RangeEnd) { $ChunkEnd = $ChunkStart.AddDays($LogAnalyticsChunkDays) }
                [void]$WorkItems.Add((& $NewWorkItem $ChunkStart $ChunkEnd ''))
                $ChunkStart         = $ChunkEnd
            }
        }
        else { [void]$WorkItems.Add((& $NewWorkItem $null $null $LogAnalyticsTimespan)) }
        Write-Verbose "Running a Log Analytics query through the $Path endpoint, starting with $($WorkItems.Count) request(s)"
    }

    Process {
        [int]$Index = 0
        while ($Index -lt $WorkItems.Count -and -not $RowLimitReached) {
            $Item                                       = $WorkItems[$Index]
            # The search endpoint takes the timespan in the URL, while the query endpoint takes it in the body
            [hashtable]$Body                            = @{ query = $LogAnalyticsQuery }
            [string]$Uri                                = $BaseUri
            if ($Item.Timespan) {
                if ($LogAnalyticsUseSearchApi) { $Uri += '?timespan=' + [System.Uri]::EscapeDataString($Item.Timespan) } else { $Body['timespan'] = $Item.Timespan }
            }
            [byte[]]$BodyBytes                          = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 5))

            # Send the request. The outcome is Ok, Split (a limit was hit), Fail (a partial error that is not a limit) or Retry
            $Response                                   = $null
            [string]$Outcome                            = 'Retry'
            [string]$FailMessage                        = ''
            [int]$RetryCount                            = 0
            while ($Outcome -eq 'Retry') {
                try {
                    Write-Verbose "Request $($Index + 1)/$($WorkItems.Count) with timespan '$($Item.Timespan)'"
                    $Response       = Invoke-RestMethod -Method Post -Uri $Uri -Headers $Headers -ContentType 'application/json; charset=utf-8' -Body $BodyBytes -TimeoutSec $LogAnalyticsTimeoutSec -Verbose:$false -ErrorAction Stop
                    $Outcome        = 'Ok'
                    $ErrorProperty  = $Response.PSObject.Properties['error']
                    if ($null -ne $ErrorProperty -and $ErrorProperty.Value) {
                        $FailMessage    = if ($ErrorProperty.Value.PSObject.Properties['message']) { [string]$ErrorProperty.Value.message } else { ($ErrorProperty.Value | ConvertTo-Json -Depth 5 -Compress) }
                        # The rows of a partial result are incomplete, so they are dropped
                        $Response       = $null
                        $Outcome        = if ($FailMessage -match $LimitPattern) { 'Split' } else { 'Fail' }
                    }
                }
                catch {
                    $ErrorInfo      = & $GetErrorInfo $_
                    $FailMessage    = $ErrorInfo.Message
                    # A request that exceeds the limits or the timeout is split, and a temporary error is retried
                    if ($ErrorInfo.IsLimit -and -not $ErrorInfo.IsThrottled) { $Outcome = 'Split'; continue }
                    if (-not $ErrorInfo.IsRetryable) { throw "Log Analytics query failed (HTTP $($ErrorInfo.StatusCode)): $($ErrorInfo.Message)" }
                    if ($RetryCount -ge $LogAnalyticsMaxRetry) { throw "Log Analytics query failed after $LogAnalyticsMaxRetry retries (HTTP $($ErrorInfo.StatusCode)): $($ErrorInfo.Message)" }
                    [int]$Delay     = [int][Math]::Min([Math]::Max($LogAnalyticsWaitTime * [Math]::Pow(2, $RetryCount), $ErrorInfo.RetryAfterMs), 60000)
                    $RetryCount++
                    Write-Warning "Request failed (HTTP $($ErrorInfo.StatusCode), retry attempt $RetryCount/$LogAnalyticsMaxRetry). Waiting $Delay milliseconds before retrying."
                    Start-Sleep -Milliseconds $Delay
                }
            }
            # Early exit: a partial error that is not a limit can not be recovered
            if ($Outcome -eq 'Fail') { throw "Log Analytics query returned a partial error: $FailMessage" }

            if ($Outcome -eq 'Split') {
                # Split the chunk in half and try the halves, when both halves stay at or above the minimum size
                if ($null -ne $Item.Start -and ($Item.End - $Item.Start).TotalMinutes -ge (2 * $MinChunkMinutes)) {
                    [datetime]$Middle   = $Item.Start.AddSeconds([Math]::Floor(($Item.End - $Item.Start).TotalSeconds / 2))
                    Write-Warning "Chunk $($Item.Timespan) exceeded the limits of Log Analytics ($FailMessage). Splitting it in two."
                    $WorkItems.RemoveAt($Index)
                    $WorkItems.InsertRange($Index, [object[]]@((& $NewWorkItem $Item.Start $Middle ''), (& $NewWorkItem $Middle $Item.End '')))
                    continue
                }
                [string]$IncompleteMessage  = "Incomplete Log Analytics result: timespan '$($Item.Timespan)' exceeded the limits and can not be split further ($FailMessage). Use a time range (LogAnalyticsStartTime) and a query that returns fewer or smaller rows."
                if ($LogAnalyticsFailOnIncompleteResult) { throw $IncompleteMessage }
                Write-Warning "$IncompleteMessage This chunk is skipped."
                $Index++
                continue
            }

            # Early exit: the query returned no table
            $Index++
            if (-not $Response.PSObject.Properties['tables'] -or @($Response.tables).Count -eq 0) { continue }

            # Convert the rows of the primary result table to objects
            $Table                                      = @($Response.tables | Where-Object { $_.name -eq 'PrimaryResult' } | Select-Object -First 1)
            $Table                                      = if ($Table.Count -gt 0) { $Table[0] } else { @($Response.tables)[0] }
            [string[]]$ColumnNames                      = @($Table.columns | ForEach-Object { $_.name })
            [int]$ColumnCount                           = $ColumnNames.Count
            [object[]]$RawRows                          = @($Table.rows)
            [System.Collections.ArrayList]$ChunkRows    = [System.Collections.ArrayList]::new($RawRows.Count)
            if ($RawRows.Count -gt 0) {
                # Expand the dynamic columns first, a column at a time, so the row loop only has to copy values
                $ExpandedColumns    = [object[]]::new($ColumnCount)
                if ($LogAnalyticsExpandDynamic) {
                    for ($c = 0; $c -lt $ColumnCount; $c++) { if ($Table.columns[$c].type -eq 'dynamic') { $ExpandedColumns[$c] = & $ExpandJsonColumn $RawRows $c } }
                }
                for ($r = 0; $r -lt $RawRows.Count; $r++) {
                    $RowValues  = $RawRows[$r]
                    $RowHash    = [ordered]@{}
                    for ($c = 0; $c -lt $ColumnCount; $c++) {
                        $ExpandedColumn = $ExpandedColumns[$c]
                        $RowHash[$ColumnNames[$c]] = if ($null -ne $ExpandedColumn) { $ExpandedColumn[$r] } else { $RowValues[$c] }
                    }
                    [void]$ChunkRows.Add([PSCustomObject]$RowHash)
                }
            }
            # Release the response of this chunk before the rows are handed over
            $Response                                   = $null
            $Table                                      = $null
            $RawRows                                    = $null
            $ExpandedColumns                            = $null

            # Apply the row limit
            if ($LogAnalyticsMaxRows -gt 0) {
                [long]$RowsSoFar    = if ($StreamMode) { $ProcessedCount } else { $PsobjectResults.Count }
                [long]$RowsLeft     = $LogAnalyticsMaxRows - $RowsSoFar
                if ($ChunkRows.Count -ge $RowsLeft) {
                    if ($ChunkRows.Count -gt $RowsLeft) { $ChunkRows.RemoveRange([int]$RowsLeft, $ChunkRows.Count - [int]$RowsLeft) }
                    $RowLimitReached    = $true
                    Write-Verbose "Row limit of $LogAnalyticsMaxRows rows reached, the rest is ignored"
                }
            }
            $ChunksDone++
            if ($StreamMode) {
                # Hand the chunk to the caller and drop it, this function keeps nothing from the chunk
                if ($ChunkRows.Count -gt 0) { $null = & $LogAnalyticsPageProcessor $ChunkRows }
                $ProcessedCount += $ChunkRows.Count
                $ChunkRows  = $null
                if ($LogAnalyticsStreamGcInterval -gt 0 -and ($ChunksDone % $LogAnalyticsStreamGcInterval) -eq 0) { [System.GC]::Collect() }
                Write-Verbose "Retrieved chunk $ChunksDone, now total: $ProcessedCount rows"
            }
            else {
                [void]$PsobjectResults.AddRange($ChunkRows)
                Write-Verbose "Retrieved chunk $ChunksDone, now total: $($PsobjectResults.Count) rows"
            }
        }

        if ($StreamMode) {
            Write-Verbose "Completed. Streamed $ProcessedCount rows to the page processor"
            return $ProcessedCount
        }
        Write-Verbose "Completed. Returning list with $($PsobjectResults.Count) rows"
        return , $PsobjectResults
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
# ==========> Primary user logic: name filters, DeviceState, device scope, sign-ins, changes and diagnostics <===========
function ConvertTo-CleanUserPrincipalName {
<#
.SYNOPSIS
    Trims a UPN and removes a leading compact GUID matching the user's Entra object ID.
#>
    [OutputType([string])]
    param(
        [string]$UserPrincipalName,
        [string]$UserId
    )
    [string]$Upn = ([string]$UserPrincipalName).Trim()
    [guid]$ParsedId = [guid]::Empty
    if ([guid]::TryParse($UserId, [ref]$ParsedId)) {
        [string]$CompactId = $ParsedId.ToString('N')
        if ($Upn.StartsWith($CompactId, [StringComparison]::OrdinalIgnoreCase)) {
            $Upn = $Upn.Substring($CompactId.Length).Trim()
        }
    }
    return $Upn
}
function ConvertTo-NameFilter {
<#
.SYNOPSIS
    Compiles name filter patterns into one case-insensitive regex, or returns null when there are no patterns.
.DESCRIPTION
    Patterns that contain regex metacharacters are used as regex. All other patterns are escaped and matched as literal substrings, so ordinary device names and UPNs (including dots) work
    without escaping. Each pattern is validated on its own, so an error names the bad pattern, and then all patterns are combined into one regex: a value that matches any pattern matches.
    The regex has a one-second match timeout to protect against catastrophic backtracking. Throws on empty or invalid patterns.
    Callers test a value with $Filter.IsMatch($Value), and a null filter means that the filter is not used.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding()]
    [OutputType([regex])]
    param(
        [Parameter(Mandatory = $false, HelpMessage = "Name filter patterns. Plain text is a case-insensitive literal substring. Default is none, which returns null")]
        [string[]]$NameFilterPatterns       = @(),

        [Parameter(Mandatory = $false, HelpMessage = "Parameter name used in error messages. Default is Name filter")]
        [string]$NameFilterParameterName    = 'Name filter'
    )
    # Early exit: no patterns, so no filter
    if ($null -eq $NameFilterPatterns -or $NameFilterPatterns.Count -eq 0) { return $null }
    [System.Text.RegularExpressions.RegexOptions]$Options   = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    [System.Collections.Generic.List[string]]$Expressions   = [System.Collections.Generic.List[string]]::new()
    foreach ($Pattern in $NameFilterPatterns) {
        if ([string]::IsNullOrWhiteSpace($Pattern)) { throw "$NameFilterParameterName cannot contain null, empty or whitespace-only patterns." }
        [string]$Expression = if ($Pattern -match '[\\^$*+?()\[\]{}|]') { $Pattern } else { [regex]::Escape($Pattern) }
        try { $null = [regex]::new($Expression, $Options) }
        catch [System.ArgumentException]            { throw "Invalid pattern '$Pattern' in ${NameFilterParameterName}: $($_.Exception.Message)" }
        $Expressions.Add("(?:$Expression)")
    }
    return [regex]::new(($Expressions -join '|'), $Options, [timespan]::FromSeconds(1))
}
function Invoke-DeviceState {
<#
.SYNOPSIS
    Creates, reads, records, saves, purges, cleans or tests DeviceState in <DeviceStateVariablePrefix>0..f (default PrimaryUserState_0..f).
.DESCRIPTION
    Stores JSON records in 16 partitions by lowercase Intune device ID, tracking outcome, user baseline, completion, first-seen time and manual-change locks.
    - Create: creates missing encrypted variables through ARM, using account parameters or discovery. Requires variable permissions and account/job read access for discovery.
    - Read: validates all partitions and normalizes legacy records. -DeviceStateAllowAbsent permits missing commands or all variables absent, but not partial or invalid state.
    - Set: records outcomes and saves every 100 changes. Successful evaluations set the baseline and clear locks, while manual changes lock the record.
    - Save: size-checks all changed partitions before writing. A save failure blocks later Set and Save calls.
    - Purge: empties all partitions, verifies and reports each result, and continues after individual failures. -DeviceStateAllowAbsent permits unavailable state.
    - Clean: removes records for deleted Intune devices and saves once, requiring a complete, unfiltered, nonempty device list.
    - Test: adds, modifies and deletes a test record, verifies each step, then restores and verifies the original variable.
    Create, Purge, Clean and Test support -WhatIf. Create returns Missing/Created/Failed counts, Read returns the store, and Purge returns Available/Purged/Failed.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "DeviceState task: Create, Read, Set, Save, Purge, Clean or Test")]
        [ValidateSet('Create', 'Read', 'Set', 'Save', 'Purge', 'Clean', 'Test')]
        [string]$DeviceStateAction,

        [Parameter(Mandatory = $false, HelpMessage = "DeviceState store from -DeviceStateAction Read. Required for Set, Save, Clean and Test. Default is none")]
        [hashtable]$DeviceStateStore,

        [Parameter(Mandatory = $false, HelpMessage = "Set: Intune managed device ID. Default is empty")]
        [string]$DeviceStateDeviceId        = '',

        [Parameter(Mandatory = $false, HelpMessage = "Set: outcome status to record for the device. Default is empty")]
        [string]$DeviceStateStatus          = '',

        [Parameter(Mandatory = $false, HelpMessage = "Set: primary user ID to record, empty when no primary user is assigned. Default is empty")]
        [AllowEmptyString()]
        [string]$DeviceStateUserId          = '',

        [Parameter(Mandatory = $false, HelpMessage = "Clean: all Intune managed devices, unfiltered. Default is none")]
        [AllowEmptyCollection()]
        [object[]]$DeviceStateDevices       = @(),

        [Parameter(Mandatory = $false, HelpMessage = "Create, Purge, Clean and Test: report scriptblock that records each outcome. Default is none")]
        [scriptblock]$DeviceStateAddReport,

        [Parameter(Mandatory = $false, HelpMessage = "Read and Purge: continue without DeviceState when the Automation commands or all 16 variables are absent. Default is false")]
        [switch]$DeviceStateAllowAbsent,

        [Parameter(Mandatory = $false, HelpMessage = "Create, Read and Purge: variable name prefix, with hex digit 0-f appended. Other actions use the store prefix. Default is 'PrimaryUserState_'")]
        [ValidatePattern('^[A-Za-z0-9_-]{1,120}$')]
        [string]$DeviceStateVariablePrefix  = 'PrimaryUserState_',

        [Parameter(Mandatory = $false, HelpMessage = "Authentication parameters (AuthTenantId, AuthClientId, AuthClientSecret, AuthCertThumbprint, AuthCertName, AuthCertPath, AuthCertPassword) used for the Graph sign-in. Default is none, which uses the managed identity")]
        [hashtable]$DeviceStateAuthParams   = @{},

        [Parameter(Mandatory = $false, HelpMessage = "Microsoft Entra cloud environment (Global, USGov, USGovDoD, China, Germany). Default is Global")]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China', 'Germany')]
        [string]$DeviceStateEnvironment     = 'Global',

        [Parameter(Mandatory = $false, HelpMessage = "Use device code flow for an interactive sign-in. Default is false")]
        [bool]$DeviceStateUseDeviceCode     = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Azure Resource Manager host of the cloud, without a trailing slash. Default is 'https://management.azure.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$DeviceStateArmBaseUri      = 'https://management.azure.com',

        [Parameter(Mandatory = $false, HelpMessage = "Subscription ID of the Automation account. Empty finds the account from the running job. Default is empty")]
        [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
        [string]$DeviceStateAASubID         = '',

        [Parameter(Mandatory = $false, HelpMessage = "Resource group name of the Automation account. Empty finds the account from the running job. Default is empty")]
        [ValidatePattern('^$|^[-\w\.\(\)]{1,90}$')]
        [string]$DeviceStateAARG            = '',

        [Parameter(Mandatory = $false, HelpMessage = "Name of the Automation account. Empty finds the account from the running job. Default is empty")]
        [ValidatePattern('^$|^[A-Za-z][A-Za-z0-9-]{4,48}[A-Za-z0-9]$')]
        [string]$DeviceStateAAName          = ''
    )

    # Validate the parameters of the action. A failed save makes every later Set and Save fail fast, so no outcome is recorded that can not be saved
    if ($DeviceStateAction -in 'Set', 'Save', 'Clean', 'Test' -and $null -eq $DeviceStateStore)         { throw "Invoke-DeviceState -DeviceStateAction $DeviceStateAction requires -DeviceStateStore." }
    if ($DeviceStateAction -in 'Create', 'Purge', 'Clean', 'Test' -and $null -eq $DeviceStateAddReport) { throw "Invoke-DeviceState -DeviceStateAction $DeviceStateAction requires -DeviceStateAddReport." }
    if ($DeviceStateAction -in 'Set', 'Save' -and $DeviceStateStore.Failure)                            { throw $DeviceStateStore.Failure }
    if ($null -ne $DeviceStateStore -and $DeviceStateStore.ContainsKey('VariablePrefix'))               { $DeviceStateVariablePrefix = $DeviceStateStore.VariablePrefix }
    [char[]]$PartitionKeys  = '0123456789abcdef'.ToCharArray()  # One variable per first hex digit of the Intune device ID
    [string]$EmptyDocument  = '{"schemaVersion":1,"devices":{}}'
    [string]$GuidPattern    = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    # True when an Automation asset error means that the variable does not exist. Only structured not-found signals are used
    $IsAssetNotFound        = {
        param([System.Management.Automation.ErrorRecord]$ErrorRecord)
        return [bool]($ErrorRecord.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound -or
            $ErrorRecord.Exception -is [System.Management.Automation.ItemNotFoundException] -or
            $ErrorRecord.Exception.GetType().Name -eq 'AssetNotFoundException' -or
            ($null -ne $ErrorRecord.Exception.InnerException -and $ErrorRecord.Exception.InnerException.GetType().Name -eq 'AssetNotFoundException'))
    }

    switch ($DeviceStateAction) {
        'Create' {
            $ErrorActionPreference                                      = 'Stop'
            [string]$AutomationApiVersion                               = '2023-11-01'
            [string]$ResourceGraphApiVersion                            = '2022-10-01'
            [string]$SetAccountHint                                     = 'Set DeviceStateAASubID, DeviceStateAARG and DeviceStateAAName, and give the identity Automation Contributor on the Automation account.'

            # Find the variables that can not be read. Early exit outside Azure Automation, or when every variable exists
            if (-not (Get-Command -Name Get-AutomationVariable -ErrorAction SilentlyContinue)) {
                & $DeviceStateAddReport -Target 'DeviceState' -Action 'Failed-DeviceStateCreate' -Details 'DeviceState variable creation failed. Error: Automation variable commands are unavailable.' -Scope Run
                Write-Warning 'The Automation variable commands are unavailable, so no DeviceState variables can be created.'
                return [PSCustomObject]@{ Missing = 0; Created = 0; Failed = 0 }
            }
            [System.Collections.Generic.List[string]]$UnreadableNames   = [System.Collections.Generic.List[string]]::new()
            foreach ($Key in $PartitionKeys) {
                [string]$Name   = "$DeviceStateVariablePrefix$Key"
                try { $null = Get-AutomationVariable -Name $Name -ErrorAction Stop }
                catch { $UnreadableNames.Add($Name) }
            }
            if ($UnreadableNames.Count -eq 0) {
                Write-Verbose 'All 16 DeviceState variables exist, so none are created'
                return [PSCustomObject]@{ Missing = 0; Created = 0; Failed = 0 }
            }
            Write-Verbose "$($UnreadableNames.Count) DeviceState variables can not be read: $($UnreadableNames -join ', ')"

            # Azure Resource Manager token with the same sign-in as Microsoft Graph
            [hashtable]$TokenParams                                     = @{ AuthEnvironment = $DeviceStateEnvironment; AuthResource = $DeviceStateArmBaseUri }
            foreach ($Key in @('AuthTenantId', 'AuthClientId', 'AuthClientSecret', 'AuthCertThumbprint', 'AuthCertName', 'AuthCertPath', 'AuthCertPassword')) { if ($DeviceStateAuthParams.ContainsKey($Key)) { $TokenParams[$Key] = $DeviceStateAuthParams[$Key] } }
            if ($DeviceStateUseDeviceCode) { $TokenParams['AuthUseDeviceCode'] = $true }
            try { [hashtable]$Headers = @{ Authorization = "Bearer $([string](Get-AzureTokenRest @TokenParams))" } }
            catch { throw "Unable to get an access token for Azure Resource Manager: $($_.Exception.Message)" }

            # Resolve the Automation account: from the three parameters, or with Azure Resource Graph and the ID of the running job
            [string]$AccountId                                          = ''
            if ($DeviceStateAASubID -and $DeviceStateAARG -and $DeviceStateAAName) { $AccountId  = "/subscriptions/$DeviceStateAASubID/resourceGroups/$DeviceStateAARG/providers/Microsoft.Automation/automationAccounts/$DeviceStateAAName" }
            else {
                # The parameters are validated without quotes, so they are safe in the query
                [string]$Query                                          = "resources | where type =~ 'microsoft.automation/automationaccounts'"
                if ($DeviceStateAASubID) { $Query += " | where subscriptionId =~ '$DeviceStateAASubID'" }
                if ($DeviceStateAARG)   { $Query += " | where resourceGroup =~ '$DeviceStateAARG'" }
                if ($DeviceStateAAName)  { $Query += " | where name =~ '$DeviceStateAAName'" }
                $Query += ' | project id'
                [System.Collections.Generic.List[string]]$AccountIds    = [System.Collections.Generic.List[string]]::new()
                [string]$SkipToken                                      = ''
                try {
                    do {
                        [hashtable]$Options = @{ resultFormat = 'objectArray' }
                        if ($SkipToken) { $Options['$skipToken'] = $SkipToken }
                        [string]$Body       = @{ query = $Query; options = $Options } | ConvertTo-Json -Depth 3 -Compress
                        $Response           = Invoke-RestMethod -Method Post -Uri "$DeviceStateArmBaseUri/providers/Microsoft.ResourceGraph/resources?api-version=$ResourceGraphApiVersion" -Headers $Headers -ContentType 'application/json' -Body $Body -Verbose:$false
                        foreach ($Row in @($Response.data)) { $AccountIds.Add([string]$Row.id) }
                        $SkipToken          = if ($Response.PSObject.Properties['$skipToken']) { [string]$Response.'$skipToken' } else { '' }
                    } while ($SkipToken)
                }
                catch { throw "Unable to list the Automation accounts with Azure Resource Graph. $SetAccountHint $($_.Exception.Message)" }
                if ($AccountIds.Count -eq 0) { throw "No Automation account was found with Azure Resource Graph. $SetAccountHint" }
                # The job ID is only known inside an Azure Automation job
                $PrivateMetadata                                        = Get-Variable -Name PSPrivateMetadata -ValueOnly -ErrorAction Ignore
                [string]$JobId                                          = ''
                if ($null -ne $PrivateMetadata) { try { $JobId = [string]$PrivateMetadata.JobId } catch { $JobId = '' } }
                if ([string]::IsNullOrWhiteSpace($JobId)) {
                    if ($AccountIds.Count -gt 1) { throw "$($AccountIds.Count) Automation accounts were found and the running job is unknown. $SetAccountHint" }
                    $AccountId  = $AccountIds[0]
                }
                else {
                    foreach ($CandidateId in $AccountIds) {
                        try {
                            $null       = Invoke-RestMethod -Method Get -Uri "$DeviceStateArmBaseUri$CandidateId/jobs/$JobId`?api-version=$AutomationApiVersion" -Headers $Headers -Verbose:$false
                            $AccountId  = $CandidateId
                            break
                        }
                        catch { Write-Verbose "The running job is not in ${CandidateId}: $($_.Exception.Message)" }
                    }
                    if (-not $AccountId) { throw "The running job $JobId was not found in any of the $($AccountIds.Count) Automation accounts that the identity can read. $SetAccountHint" }
                }
            }
            [string]$AccountName                                        = $AccountId.Split('/')[-1]
            Write-Verbose "DeviceState variables are created in the Automation account $AccountId"

            # List the variables of the account, so an existing variable that can not be read is not overwritten here
            [System.Collections.Generic.HashSet[string]]$ExistingNames  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            [string]$NextUri                                            = "$DeviceStateArmBaseUri$AccountId/variables?api-version=$AutomationApiVersion"
            try {
                while ($NextUri) {
                    $Response   = Invoke-RestMethod -Method Get -Uri $NextUri -Headers $Headers -Verbose:$false
                    foreach ($Variable in @($Response.value)) { $null = $ExistingNames.Add([string]$Variable.name) }
                    $NextUri    = if ($Response.PSObject.Properties['nextLink'] -and $Response.nextLink) { [string]$Response.nextLink } else { '' }
                }
            }
            catch { throw "Unable to list the variables of the Automation account $AccountName. $SetAccountHint $($_.Exception.Message)" }
            [string[]]$MissingNames                                     = @($UnreadableNames | Where-Object { -not $ExistingNames.Contains($_) })
            if ($MissingNames.Count -eq 0) {
                Write-Verbose 'Every unreadable DeviceState variable exists, so none are created'
                return [PSCustomObject]@{ Missing = 0; Created = 0; Failed = 0 }
            }

            # Create each missing variable with the empty DeviceState. A failure on one variable is reported and the others still run
            [string]$ValueJson                                          = ConvertTo-Json -InputObject $EmptyDocument -Compress
            [int]$CreatedCount                                          = 0
            [int]$FailedCount                                           = 0
            foreach ($Name in $MissingNames) {
                try {
                    if ($PSCmdlet.ShouldProcess("Automation variable $Name in $AccountName", 'Create with an empty DeviceState')) {
                        [string]$Body   = @{ name = $Name; properties = @{ value = $ValueJson; isEncrypted = $true; description = 'DeviceState of Set-IntunePrimaryUsers' } } | ConvertTo-Json -Depth 3 -Compress
                        $null   = Invoke-RestMethod -Method Put -Uri "$DeviceStateArmBaseUri$AccountId/variables/$Name`?api-version=$AutomationApiVersion" -Headers $Headers -ContentType 'application/json' -Body $Body -Verbose:$false
                        $CreatedCount++
                        & $DeviceStateAddReport -Target $Name -OldValue 'absent' -NewValue '0 devices' -Action 'Success-DeviceStateCreated' -Details "Empty DeviceState variable created. Account: $AccountName." -Scope Run
                    }
                    else {
                        [string]$DeclinedAction = if ($WhatIfPreference) { 'whatif-DeviceStateCreate' } else { 'Skipped-ActionDeclined' }
                        [string]$DeclinedDetails = if ($WhatIfPreference) { 'Would create an empty DeviceState variable.' } else { 'Change declined through ShouldProcess. No DeviceState request sent.' }
                        & $DeviceStateAddReport -Target $Name -OldValue 'absent' -NewValue '0 devices' -Action $DeclinedAction -Details $DeclinedDetails -Scope Run
                    }
                }
                catch {
                    $FailedCount++
                    [string]$Details    = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { " $($_.ErrorDetails.Message)" } else { '' }
                    & $DeviceStateAddReport -Target $Name -OldValue 'absent' -NewValue 'FailedDuringProcessing' -Action 'Failed-DeviceStateCreate' -Details "DeviceState variable creation failed. Error: $($_.Exception.Message)$Details" -Scope Run
                    Write-Warning "Failed to create Automation variable ${Name}: $($_.Exception.Message)$Details"
                }
            }
            Write-Verbose "Created $CreatedCount of $($MissingNames.Count) missing DeviceState variables"
            return [PSCustomObject]@{ Missing = $MissingNames.Count; Created = $CreatedCount; Failed = $FailedCount }
        }
        'Read' {
            # Early exit: outside Azure Automation there is no DeviceState
            if (-not (Get-Command -Name Get-AutomationVariable -ErrorAction SilentlyContinue)) {
                if (-not $DeviceStateAllowAbsent) { throw 'The Automation variable commands are unavailable, so DeviceState cannot be read.' }
                Write-Warning 'The Automation variable commands are unavailable, continuing without DeviceState.'
                return $null
            }
            # PowerShell 7 can return the JSON times as DateTime and Windows PowerShell returns text, so both are converted to UTC. An unknown time is MinValue
            [System.Globalization.DateTimeStyles]$UtcStyles     = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
            $ToUtc                                              = {
                param($Value)
                if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
                [datetime]$Parsed   = [datetime]::MinValue
                if ($Value -and [datetime]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $UtcStyles, [ref]$Parsed)) { return $Parsed }
                return [datetime]::MinValue
            }
            # Load, validate and normalize each variable
            [hashtable]$NewStore    = @{ Partitions = @{}; Dirty = @{}; Pending = 0; Failure = $null; VariablePrefix = $DeviceStateVariablePrefix }
            [System.Collections.Generic.List[string]]$Missing   = [System.Collections.Generic.List[string]]::new()
            [int]$RecordCount                                   = 0
            foreach ($Prefix in $PartitionKeys) {
                [string]$Name   = "$DeviceStateVariablePrefix$Prefix"
                try {
                    try { $Json = Get-AutomationVariable -Name $Name -ErrorAction Stop }
                    catch {
                        # Early exit: a confirmed absent variable is only tolerated when all 16 are absent
                        if ($DeviceStateAllowAbsent -and (& $IsAssetNotFound $_)) { $Missing.Add($Name); continue }
                        throw
                    }
                    if ($Json -isnot [string] -or [string]::IsNullOrWhiteSpace($Json)) { throw 'Expected a nonempty JSON string.' }
                    $Document           = ConvertFrom-Json -InputObject $Json -ErrorAction Stop
                    if ($null -eq $Document -or -not $Document.PSObject.Properties['schemaVersion'] -or $Document.schemaVersion -ne 1 -or
                        -not $Document.PSObject.Properties['devices'] -or $Document.devices -isnot [System.Management.Automation.PSCustomObject]) { throw 'Expected {"schemaVersion":1,"devices":{}}.' }
                    [hashtable]$Records = @{}
                    foreach ($Property in $Document.devices.PSObject.Properties) {
                        [string]$Id             = $Property.Name.ToLowerInvariant()
                        $Record                 = $Property.Value
                        if ($Id -notmatch $GuidPattern -or $Id.Substring(0, 1) -ne [string]$Prefix -or $null -eq $Record -or
                            -not $Record.PSObject.Properties['completed'] -or $Record.completed -isnot [bool] -or
                            -not $Record.PSObject.Properties['status'] -or $Record.status -isnot [string] -or
                            -not $Record.PSObject.Properties['evaluatedUtc'] -or -not $Record.PSObject.Properties['userId']) { throw "Invalid device record '$Id'." }
                        if ($Record.PSObject.Properties['baselineUserId'] -and $Record.baselineUserId -isnot [string]) { throw "Invalid baseline in device record '$Id'." }
                        if ($Record.PSObject.Properties['locked'] -and $Record.locked -isnot [bool]) { throw "Invalid locked flag in device record '$Id'." }
                        if ($Records.ContainsKey($Id)) { throw "Duplicate device record '$Id'." }
                        [datetime]$EvaluatedUtc = & $ToUtc                                                  $Record.evaluatedUtc
                        [datetime]$FirstSeenUtc = if ($Record.PSObject.Properties['firstSeenUtc']) { & $ToUtc   $Record.firstSeenUtc } else { [datetime]::MinValue }
                        if ($FirstSeenUtc -le [datetime]::MinValue) { $FirstSeenUtc = $EvaluatedUtc }
                        [string]$Baseline       = ''
                        if ($Record.PSObject.Properties['baselineUserId']) { $Baseline = [string]$Record.baselineUserId } elseif ($Record.completed -and $Record.status -in 'Correct', 'Correct-PrimaryUser', 'Success-Updated', 'Success-PrimaryUserSet') { $Baseline = [string]$Record.userId }
                        $Records[$Id] = @{
                            status          = [string]$Record.status
                            userId          = [string]$Record.userId
                            evaluatedUtc    = $EvaluatedUtc.ToString('o')
                            completed       = [bool]$Record.completed
                            baselineUserId  = $Baseline
                            firstSeenUtc    = $FirstSeenUtc.ToString('o')
                            locked          = [bool]($Record.PSObject.Properties['locked'] -and $Record.locked)
                        }
                    }
                    $RecordCount += $Records.Count
                    $NewStore.Partitions[[string]$Prefix] = @{ schemaVersion = 1; devices = $Records }
                }
                catch { throw "Cannot load Automation variable '$Name'. Precreate all 16 encrypted String variables in this Automation account. $($_.Exception.Message)" }
            }
            # All absent means no DeviceState, some absent means a broken DeviceState
            if ($Missing.Count -eq $PartitionKeys.Length) {
                Write-Warning 'All 16 DeviceState variables are absent, continuing without DeviceState.'
                return $null
            }
            if ($Missing.Count -gt 0) { throw "Incomplete DeviceState: missing $($Missing -join ', '). Refusing to continue without it." }
            Write-Verbose "Loaded DeviceState with $RecordCount device records"
            return $NewStore
        }
        'Set' {
            [string]$Id             = $DeviceStateDeviceId.ToLowerInvariant()
            if ($Id -notmatch $GuidPattern) {
                $DeviceStateStore.Failure = "Cannot save DeviceState for the invalid Intune device ID '$DeviceStateDeviceId'."
                throw $DeviceStateStore.Failure
            }
            [string]$Prefix         = $Id.Substring(0, 1)
            $Records                = $DeviceStateStore.Partitions[$Prefix].devices
            [bool]$Succeeded        = $DeviceStateStatus -in 'Correct', 'Correct-PrimaryUser', 'Success-Updated', 'Success-PrimaryUserSet'
            [string]$Baseline       = ''
            [bool]$Locked           = $false
            [bool]$Completed        = $Succeeded
            [string]$FirstSeenUtc   = [datetime]::UtcNow.ToString('o')
            $Existing               = $Records[$Id]
            if ($null -ne $Existing) {
                $Baseline       = $Existing.baselineUserId
                $Locked         = $Existing.locked
                $Completed      = $Succeeded -or $Existing.completed
                $FirstSeenUtc   = $Existing.firstSeenUtc
            }
            if ($Succeeded) { $Baseline = $DeviceStateUserId; $Locked = $false }
            if ($DeviceStateStatus -in 'Skipped-ManualChange', 'Skipped-ManualChangeLocked', 'Skipped-ManualUserChanged', 'Skipped-ManualUserRemoved') { $Locked = $true }
            $Records[$Id] = @{
                status          = $DeviceStateStatus
                userId          = $DeviceStateUserId
                evaluatedUtc    = [datetime]::UtcNow.ToString('o')
                completed       = $Completed
                baselineUserId  = $Baseline
                firstSeenUtc    = $FirstSeenUtc
                locked          = $Locked
            }
            $DeviceStateStore.Dirty[$Prefix] = $true
            $DeviceStateStore.Pending++
            if ($DeviceStateStore.Pending -ge 100) { Invoke-DeviceState -DeviceStateAction Save -DeviceStateStore $DeviceStateStore }
            return
        }
        'Save' {
            try {
                # Serialize and size-check every changed partition before the first write
                [hashtable]$Payloads    = @{}
                foreach ($Prefix in @($DeviceStateStore.Dirty.Keys)) {
                    [string]$Json   = ConvertTo-Json -InputObject $DeviceStateStore.Partitions[$Prefix] -Depth 6 -Compress -ErrorAction Stop
                    if ($Json.Length -gt 1048576) { throw "$DeviceStateVariablePrefix$Prefix exceeds the 1,048,576-character limit. No data was truncated." }
                    $Payloads[$Prefix] = $Json
                }
                foreach ($Prefix in @($Payloads.Keys)) {
                    Set-AutomationVariable -Name "$DeviceStateVariablePrefix$Prefix" -Value $Payloads[$Prefix] -ErrorAction Stop
                    $DeviceStateStore.Dirty.Remove($Prefix)
                }
                $DeviceStateStore.Pending = 0
            }
            catch {
                $DeviceStateStore.Failure = "DeviceState checkpoint failed: $($_.Exception.Message)"
                throw $DeviceStateStore.Failure
            }
            return
        }
        'Purge' {
            [int]$PurgedCount               = 0
            [int]$FailedCount               = 0
            [int]$AbsentCount               = 0
            # Early exit: outside Azure Automation there are no DeviceState variables to purge
            if (-not (Get-Command -Name Get-AutomationVariable, Set-AutomationVariable -ErrorAction SilentlyContinue)) {
                if ($DeviceStateAllowAbsent) {
                    Write-Warning 'The Automation variable commands are unavailable, there is no DeviceState to purge.'
                    return [PSCustomObject]@{ Available = $false; Purged = 0; Failed = 0 }
                }
                throw 'The Automation variable commands are unavailable, so DeviceState cannot be purged. Run FixPurgeDeviceState in an Azure Automation runbook.'
            }
            # Read every variable, only to report what is removed and to find out if there is any DeviceState. Unreadable or malformed content is overwritten anyway
            [hashtable]$StoredJsonByName    = @{}
            [hashtable]$OldValueByName      = @{}
            foreach ($Prefix in $PartitionKeys) {
                [string]$Name   = "$DeviceStateVariablePrefix$Prefix"
                $OldValueByName[$Name] = 'unreadable'
                try {
                    $StoredJsonByName[$Name] = Get-AutomationVariable -Name $Name -ErrorAction Stop
                    if ($StoredJsonByName[$Name] -isnot [string] -or [string]::IsNullOrWhiteSpace($StoredJsonByName[$Name])) { $OldValueByName[$Name] = 'empty value' } else { $OldValueByName[$Name] = "$(@((ConvertFrom-Json -InputObject $StoredJsonByName[$Name] -ErrorAction Stop).devices.PSObject.Properties).Count) devices" }
                }
                catch {
                    if (& $IsAssetNotFound $_) { $AbsentCount++; $OldValueByName[$Name] = 'absent' }
                    Write-Verbose "The current content of $Name could not be read and will be overwritten: $($_.Exception.Message)"
                }
            }
            # Early exit: all variables are absent, so there is no DeviceState to purge
            if ($DeviceStateAllowAbsent -and $AbsentCount -eq $PartitionKeys.Length) {
                Write-Warning 'All 16 DeviceState variables are absent, there is no DeviceState to purge.'
                return [PSCustomObject]@{ Available = $false; Purged = 0; Failed = 0 }
            }
            # Reset each variable and verify the write. A failure on one variable is reported and the others still run
            foreach ($Prefix in $PartitionKeys) {
                [string]$Name       = "$DeviceStateVariablePrefix$Prefix"
                [string]$OldValue   = $OldValueByName[$Name]
                try {
                    # Early exit: the variable already holds the empty DeviceState
                    if ($StoredJsonByName[$Name] -ceq $EmptyDocument) {
                        & $DeviceStateAddReport -Target $Name -OldValue $OldValue -NewValue '0 devices' -Action 'Correct-DeviceStateEmpty' -Details 'DeviceState is already empty. No changes needed.' -Scope Run
                        continue
                    }
                    if ($PSCmdlet.ShouldProcess("Automation variable $Name ($OldValue)", 'Reset to an empty DeviceState')) {
                        Set-AutomationVariable -Name $Name -Value $EmptyDocument -ErrorAction Stop
                        if ((Get-AutomationVariable -Name $Name -ErrorAction Stop) -cne $EmptyDocument) { throw 'The stored value does not match the empty DeviceState after the write.' }
                        $PurgedCount++
                        & $DeviceStateAddReport -Target $Name -OldValue $OldValue -NewValue '0 devices' -Action 'Success-DeviceStatePurged' -Details 'DeviceState reset to an empty state.' -Scope Run
                    }
                    else {
                        [string]$DeclinedAction = if ($WhatIfPreference) { 'whatif-DeviceStatePurge' } else { 'Skipped-ActionDeclined' }
                        [string]$DeclinedDetails = if ($WhatIfPreference) { 'Would reset DeviceState to an empty state.' } else { 'Change declined through ShouldProcess. No DeviceState request sent.' }
                        & $DeviceStateAddReport -Target $Name -OldValue $OldValue -NewValue '0 devices' -Action $DeclinedAction -Details $DeclinedDetails -Scope Run
                    }
                }
                catch {
                    $FailedCount++
                    & $DeviceStateAddReport -Target $Name -OldValue $OldValue -NewValue 'FailedDuringProcessing' -Action 'Failed-DeviceStatePurge' -Details "DeviceState reset failed. Error: $($_.Exception.Message)" -Scope Run
                    Write-Warning "Failed to purge Automation variable $Name`: $($_.Exception.Message)"
                }
            }
            if ($FailedCount -gt 0) { Write-Warning "$FailedCount of 16 DeviceState variables could not be purged, so DeviceState is only partly reset. Fix the cause and run FixPurgeDeviceState again." }
            Write-Verbose "Purged $PurgedCount of 16 DeviceState variables"
            return [PSCustomObject]@{ Available = ($AbsentCount -lt $PartitionKeys.Length); Purged = $PurgedCount; Failed = $FailedCount }
        }
        'Clean' {
            # Early exit: without a device list every record would look stale
            [System.Collections.Generic.HashSet[string]]$ExistingIds    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($Device in $DeviceStateDevices) { if (-not [string]::IsNullOrWhiteSpace([string]$Device.id)) { [void]$ExistingIds.Add([string]$Device.id) } }
            if ($ExistingIds.Count -eq 0) { throw 'FixCleanDeviceState found no Intune managed devices, so it refuses to remove any DeviceState record.' }
            # Remove the records of devices that no longer exist, then save once
            [int]$Total                                                 = 0
            [int]$Removed                                               = 0
            foreach ($Prefix in @($DeviceStateStore.Partitions.Keys)) {
                $Records    = $DeviceStateStore.Partitions[$Prefix].devices
                foreach ($Id in @($Records.Keys)) {
                    $Total++
                    if ($ExistingIds.Contains($Id)) { continue }
                    [string]$OldUser    = [string]$Records[$Id].userId
                    $Removed++
                    if ($PSCmdlet.ShouldProcess("DeviceState record $Id", 'Remove, the device no longer exists in Intune')) {
                        $Records.Remove($Id)
                        $DeviceStateStore.Dirty[[string]$Prefix] = $true
                        & $DeviceStateAddReport -Target $Id -OldValue $OldUser -NewValue 'Removed' -Action 'Success-DeviceStateCleaned' -Details 'DeviceState record removed. Device no longer exists in Intune.' -Scope Run
                    }
                    else {
                        [string]$DeclinedAction = if ($WhatIfPreference) { 'whatif-DeviceStateClean' } else { 'Skipped-ActionDeclined' }
                        [string]$DeclinedDetails = if ($WhatIfPreference) { 'Would remove DeviceState record. Device no longer exists in Intune.' } else { 'Change declined through ShouldProcess. No DeviceState request sent.' }
                        & $DeviceStateAddReport -Target $Id -OldValue $OldUser -NewValue 'Removed' -Action $DeclinedAction -Details $DeclinedDetails -Scope Run
                    }
                }
            }
            if ($DeviceStateStore.Dirty.Count -gt 0) { Invoke-DeviceState -DeviceStateAction Save -DeviceStateStore $DeviceStateStore }
            Write-Output "FixCleanDeviceState: checked $Total records against $($ExistingIds.Count) Intune devices, and $Removed stale records $(if ($WhatIfPreference) { 'would be ' })removed."
            return
        }
        'Test' {
            # A valid device ID that no real Intune device has. Its first character picks the partition
            [string]$TestId     = 'ffffffff-ffff-4fff-8fff-ffffffffffff'
            [string]$Prefix     = $TestId.Substring(0, 1)
            [string]$Name       = "$DeviceStateVariablePrefix$Prefix"
            # Early exit: only preview the test
            if (-not $PSCmdlet.ShouldProcess("Automation variable $Name", 'Add, modify and delete a test record in DeviceState and restore it')) {
                [string]$DeclinedAction = if ($WhatIfPreference) { 'whatif-DeviceStateTest' } else { 'Skipped-ActionDeclined' }
                [string]$DeclinedDetails = if ($WhatIfPreference) { 'Would add, modify and delete a DeviceState test record, then restore the original value.' } else { 'Change declined through ShouldProcess. No DeviceState request sent.' }
                & $DeviceStateAddReport -Target $Name -OldValue 'N/A' -NewValue 'N/A' -Action $DeclinedAction -Details $DeclinedDetails -Scope Test
                return
            }
            # Reads the test record back from the saved variable, or $null when it is not there
            $ReadSavedRecord    = {
                $Document   = ConvertFrom-Json -InputObject (Get-AutomationVariable -Name $Name -ErrorAction Stop) -ErrorAction Stop
                $Property   = $Document.devices.PSObject.Properties[$TestId]
                if ($null -eq $Property) { return $null }
                return $Property.Value
            }
            # Add, modify and delete the test record, saving and reading back each step
            $OriginalJson       = Get-AutomationVariable -Name $Name -ErrorAction Stop
            [bool]$Failed       = $false
            try {
                foreach ($Step in @(@{ Text = 'Added'; Reason = 'Add'; User = 'devicestate-access-test-added' }, @{ Text = 'Modified'; Reason = 'Modify'; User = 'devicestate-access-test-modified' }, @{ Text = 'Deleted'; Reason = 'Delete'; User = '' })) {
                    if ($Step.User) { Invoke-DeviceState -DeviceStateAction Set -DeviceStateStore $DeviceStateStore -DeviceStateDeviceId $TestId -DeviceStateStatus 'Correct-PrimaryUser' -DeviceStateUserId $Step.User }
                    else { $null = $DeviceStateStore.Partitions[$Prefix].devices.Remove($TestId); $DeviceStateStore.Dirty[$Prefix] = $true }
                    Invoke-DeviceState -DeviceStateAction Save -DeviceStateStore $DeviceStateStore
                    $Saved  = & $ReadSavedRecord
                    if ($Step.User -and ($null -eq $Saved -or $Saved.baselineUserId -ne $Step.User)) { throw "The $($Step.Text.ToLower()) test record was not found in the saved DeviceState." }
                    if (-not $Step.User -and $null -ne $Saved) { throw 'The test record is still in the saved DeviceState after the delete.' }
                    & $DeviceStateAddReport -Target $Name -OldValue 'N/A' -NewValue $Step.Text -Action "Correct-DeviceStateTest$($Step.Reason)" -Details "DeviceState test record $($Step.Text.ToLowerInvariant()) and verified." -Scope Test
                }
            }
            catch {
                $Failed = $true
                & $DeviceStateAddReport -Target $Name -OldValue 'N/A' -NewValue 'FailedDuringProcessing' -Action 'Failed-DeviceStateTest' -Details "DeviceState access test failed. Error: $($_.Exception.Message)" -Scope Test
                Write-Warning "The DeviceState access test failed on $Name`: $($_.Exception.Message)"
            }
            finally {
                # Always put the original value back, so a failed step never leaves a test record behind
                try {
                    if ((Get-AutomationVariable -Name $Name -ErrorAction Stop) -cne $OriginalJson) {
                        Set-AutomationVariable -Name $Name -Value $OriginalJson -ErrorAction Stop
                        if ((Get-AutomationVariable -Name $Name -ErrorAction Stop) -cne $OriginalJson) { throw 'The stored value differs from the original after the restore.' }
                        & $DeviceStateAddReport -Target $Name -OldValue 'Test changes' -NewValue 'Original value' -Action 'Correct-DeviceStateTestRestore' -Details 'Original DeviceState value restored and verified.' -Scope Test
                    }
                }
                catch {
                    $Failed = $true
                    & $DeviceStateAddReport -Target $Name -OldValue 'Test changes' -NewValue 'FailedDuringRestore' -Action 'Failed-DeviceStateRestore' -Details "Original DeviceState value could not be restored. Error: $($_.Exception.Message)" -Scope Test
                    Write-Warning "The original value of $Name could not be restored: $($_.Exception.Message). Restore it from a backup of DeviceState and check that no test record with the device ID $TestId remains."
                }
            }
            if ($Failed) { throw "The DeviceState access test failed. Check that the account can read and write the $Name Automation variable." }
            Write-Output "TestAccess (DeviceState) passed: a test record was added, modified and deleted in $Name, and the original value is in place."
            return
        }
    }
}

function Get-ManagedDevicesInScope {
<#
.SYNOPSIS
    Gets the Intune managed devices in scope (operating system, activity, management type, device name and group membership) and marks the devices in the clear groups.
.DESCRIPTION
    Builds one server-side Graph filter (management agent, last sync, operating system) and applies the name and group filters page by page while streaming, so devices outside the scope are never kept in memory.
    Only the fields the script uses are kept, as IntuneDeviceLite objects.
    The group filters use every group whose display name or object ID matches the filter. A display name that is not a GUID must match exactly one group,
    The devices in any clear group, also through nested groups, get inClearGroup. The group members are read page by page and only the device IDs are kept.
.OUTPUTS
    Array of IntuneDeviceLite.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, HelpMessage = "Operating systems to include (All, Windows, Android, iOS, macOS). Default is All")]
        [ValidateSet('All', 'Windows', 'Android', 'iOS', 'macOS')]
        [string[]]$DeviceFilterOS               = @('All'),

        [Parameter(Mandatory = $false, HelpMessage = "Only include devices that synced within this many days, 0 includes all devices. Default is 0")]
        [ValidateRange(0, 365)]
        [int]$DeviceFilterTimespan              = 0,

        [Parameter(Mandatory = $false, HelpMessage = "Include only Intune-managed devices (true), or also co-managed devices (false). Default is true")]
        [bool]$DeviceFilterIntuneOnly           = $true,

        [Parameter(Mandatory = $false, HelpMessage = "Include device names that match this filter from ConvertTo-NameFilter. Default is none (all)")]
        [regex]$DeviceFilterIncludeNames        = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Exclude device names that match this filter from ConvertTo-NameFilter. Exclusions take precedence. Default is none")]
        [regex]$DeviceFilterExcludeNames        = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Include devices in groups whose display name matches this filter from ConvertTo-NameFilter. Default is none (all)")]
        [regex]$DeviceFilterIncludeGroups       = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Exclude devices in groups whose display name matches this filter from ConvertTo-NameFilter. Exclusions take precedence. Default is none")]
        [regex]$DeviceFilterExcludeGroups       = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Object IDs or exact display names of the clear groups, whose devices (also in nested groups) get inClearGroup. Default is empty (no clear group)")]
        [string[]]$DeviceFilterClearUserGroups  = @(),

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for failed requests. Default is 10")]
        [ValidateRange(1, 10)]
        [int]$DeviceFilterGraphMaxRetry         = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Wait time in milliseconds between throttled requests. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$DeviceFilterGraphWaitTime         = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Graph host of the cloud. Default is 'https://graph.microsoft.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$DeviceFilterGraphBaseURL       = 'https://graph.microsoft.com',

        [Parameter(Mandatory = $false, HelpMessage = "Report scriptblock that records each device excluded by the name or group filters with the reason. Default is none, which drops them without a report")]
        [scriptblock]$DeviceFilterAddReport     = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Tracks retrieved devices until a terminal report result is recorded, including partial retrieval failures")]
        [scriptblock]$DeviceFilterTrackDevice   = $null
    )

    Begin {
        [System.Collections.Generic.List[object]]$SelectedDevices   = [System.Collections.Generic.List[object]]::new()
        [hashtable]$Counts  = @{ Retrieved = 0; Selected = 0; Clear = 0 }
        [System.Globalization.DateTimeStyles]$UtcStyles             = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        # Returns the Entra device IDs of the transitive device members of the groups that match a name filter, or of one group by object ID or exact display name.
        $GetGroupDeviceIds                                          = {
            param([regex]$NameFilter, [string]$IdOrName)
            [System.Collections.Generic.HashSet[string]]$DeviceIds  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            [System.Collections.Generic.List[object]]$Groups        = [System.Collections.Generic.List[object]]::new()
            [guid]$ParsedGuid                                       = [guid]::Empty
            if ($null -ne $NameFilter) {
                [scriptblock]$FindMatchingNames = {
                    param($Page)
                    foreach ($Group in $Page) { if ($NameFilter.IsMatch([string]$Group.displayName)) { $Groups.Add([PSCustomObject]@{ id = [string]$Group.id; displayName = [string]$Group.displayName }) } }
                }.GetNewClosure()
                $null                           = Invoke-MgGraphRequestSingle -GraphMethod 'GET' -GraphObject 'groups' -GraphProperties 'id,displayName' `
                    -GraphPageProcessor $FindMatchingNames -GraphMaxRetry $DeviceFilterGraphMaxRetry -GraphWaitTime $DeviceFilterGraphWaitTime -GraphBaseUri $DeviceFilterGraphBaseURL -GraphFailOnIncompleteResult
                Write-Verbose "Found $($Groups.Count) groups that match the name filter"
            }
            elseif ([guid]::TryParse($IdOrName, [ref]$ParsedGuid)) { $Groups.Add([PSCustomObject]@{ id = $ParsedGuid.ToString(); displayName = $IdOrName }) }
            else {
                Write-Verbose "Looking up the group by display name: $IdOrName"
                [string]$Escaped            = $IdOrName.Replace("'", "''")
                [scriptblock]$FindExactName = {
                    param($Page)
                    foreach ($Group in $Page) { if ([string]$Group.displayName -ieq $IdOrName) { $Groups.Add([PSCustomObject]@{ id = [string]$Group.id; displayName = [string]$Group.displayName }) } }
                }.GetNewClosure()
                $null                       = Invoke-MgGraphRequestSingle -GraphMethod 'GET' -GraphObject 'groups' -GraphProperties 'id,displayName' -GraphFilters "displayName eq '$Escaped'" `
                    -GraphPageProcessor $FindExactName -GraphMaxRetry $DeviceFilterGraphMaxRetry -GraphWaitTime $DeviceFilterGraphWaitTime -GraphBaseUri $DeviceFilterGraphBaseURL -GraphFailOnIncompleteResult
                if ($Groups.Count -eq 0) { throw "'$IdOrName' matches no group display name. Use the group object ID or the exact display name." }
                if ($Groups.Count -gt 1) { throw "'$IdOrName' matches $($Groups.Count) groups with that display name. Use the group object ID instead." }
            }
            $NoDeviceIdCount                                        = [ref]0
            [scriptblock]$CollectDevices                            = {
                param($Page)
                foreach ($Member in $Page) {
                    if ($Member.'@odata.type' -ne '#microsoft.graph.device') { continue }
                    if ([string]::IsNullOrEmpty($Member.deviceId)) { $NoDeviceIdCount.Value++ } else { [void]$DeviceIds.Add([string]$Member.deviceId) }
                }
            }.GetNewClosure()
            foreach ($Group in $Groups) {
                $null   = Invoke-MgGraphRequestSingle -GraphMethod 'GET' -GraphObject "groups/$($Group.id)/transitiveMembers" -GraphProperties 'id,deviceId' `
                    -GraphPageProcessor $CollectDevices -GraphMaxRetry $DeviceFilterGraphMaxRetry -GraphWaitTime $DeviceFilterGraphWaitTime -GraphBaseUri $DeviceFilterGraphBaseURL -GraphFailOnIncompleteResult
            }
            if ($NoDeviceIdCount.Value -gt 0) { Write-Warning "$($NoDeviceIdCount.Value) device members of the group(s) were returned without a device ID, so they cannot be matched. The identity most likely lacks the Device.Read.All Graph permission." }
            if ($null -eq $NameFilter -and $DeviceIds.Count -eq 0) { Write-Warning "The group '$($Groups[0].displayName)' has no device members." }
            Write-Verbose "Found $($DeviceIds.Count) device IDs in $($Groups.Count) groups"
            # The leading comma returns the HashSet itself instead of its items
            return , $DeviceIds
        }
    }

    Process {
        # One server-side filter from the optional parts. Graph expects UTC timestamps
        [System.Collections.Generic.List[string]]$FilterParts   = [System.Collections.Generic.List[string]]::new()
        if ($DeviceFilterIntuneOnly) { $FilterParts.Add("managementAgent eq 'mdm'") }
        if ($DeviceFilterTimespan -gt 0) { $FilterParts.Add("lastSyncDateTime ge $([datetime]::UtcNow.AddDays(-$DeviceFilterTimespan).ToString('yyyy-MM-ddTHH:mm:ssZ'))") }
        if ($DeviceFilterOS -notcontains 'All' -and $DeviceFilterOS.Count -gt 0) { $FilterParts.Add('(' + (@($DeviceFilterOS | ForEach-Object { "operatingSystem eq '$_'" }) -join ' or ') + ')') }
        [string]$GraphFilterString                              = if ($FilterParts.Count -gt 0) { $FilterParts -join ' and ' } else { $null }
        Write-Verbose "Using device filter: $GraphFilterString"

        # The device IDs of the group filters and the clear groups, only when they are used. The device IDs of all clear groups are combined in one set
        $IncludedIds                                            = $null
        $ExcludedIds                                            = $null
        $ClearIds                                               = $null
        [string]$GroupTarget = 'DeviceFilterIncludeGroups'
        try {
            if ($null -ne $DeviceFilterIncludeGroups) { $IncludedIds = & $GetGroupDeviceIds -NameFilter $DeviceFilterIncludeGroups }
            $GroupTarget = 'DeviceFilterExcludeGroups'
            if ($null -ne $DeviceFilterExcludeGroups) { $ExcludedIds = & $GetGroupDeviceIds -NameFilter $DeviceFilterExcludeGroups }
            foreach ($ClearGroup in $DeviceFilterClearUserGroups) {
                if ([string]::IsNullOrWhiteSpace($ClearGroup)) { continue }
                $GroupTarget = $ClearGroup.Trim()
                $GroupIds = & $GetGroupDeviceIds -IdOrName $GroupTarget
                if ($null -eq $ClearIds) { $ClearIds = $GroupIds } else { $ClearIds.UnionWith($GroupIds) }
            }
        }
        catch {
            if ($null -ne $DeviceFilterAddReport) { & $DeviceFilterAddReport -Target $GroupTarget -Action 'Failed-GroupResolution' -Details "Device group could not be resolved or read. Error: $($_.Exception.Message)" -Scope Group }
            throw
        }

        # Stream the devices and keep only the devices in scope
        [bool]$FilterNames                                      = $null -ne $DeviceFilterIncludeNames -or $null -ne $DeviceFilterExcludeNames
        [scriptblock]$DevicePageProcessor                       = {
            param($Page)
            foreach ($Item in $Page) {
                $Counts.Retrieved++
                [string]$EntraId        = [string]$Item.azureADDeviceId
                [string]$CurrentUpn     = ConvertTo-CleanUserPrincipalName -UserPrincipalName $Item.userPrincipalName -UserId $Item.userId
                if ($null -ne $DeviceFilterTrackDevice) { & $DeviceFilterTrackDevice -Device $Item -CurrentUpn $CurrentUpn }
                if ($FilterNames) {
                    [string]$Name   = [string]$Item.deviceName
                    [string]$NameReason = ''
                    [string]$NameAction = 'Skipped-DeviceNameFilter'
                    if ([string]::IsNullOrWhiteSpace($Name)) { $NameAction = 'Skipped-MissingDeviceName'; $NameReason = 'Device has no name. Configured device-name filters cannot be evaluated.' }
                    elseif ($null -ne $DeviceFilterExcludeNames -and $DeviceFilterExcludeNames.IsMatch($Name)) { $NameReason = 'Device excluded by name filter. Matched DeviceFilterExcludeNames.' }
                    elseif ($null -ne $DeviceFilterIncludeNames -and -not $DeviceFilterIncludeNames.IsMatch($Name)) { $NameReason = 'Device excluded by name filter. No match for DeviceFilterIncludeNames.' }
                    if ($NameReason) {
                        if ($null -ne $DeviceFilterAddReport) { & $DeviceFilterAddReport -Target $(if ($Name) { $Name } else { [string]$Item.id }) -OldValue $(if ($Item.userId -and $CurrentUpn) { $CurrentUpn } else { 'No.CurrentPrimaryUser' }) -NewValue 'N/A' -Action $NameAction -Details $NameReason -ReportDeviceId $Item.id }
                        continue
                    }
                }
                [string]$GroupReason    = ''
                if ($null -ne $ExcludedIds -and $ExcludedIds.Contains($EntraId)) { $GroupReason = 'Skipped-GroupFilter'; [string]$GroupDetails = 'Device excluded by group filter. Member of a DeviceFilterExcludeGroups group.' }
                elseif ($null -ne $IncludedIds -and -not $IncludedIds.Contains($EntraId)) { $GroupReason = 'Skipped-GroupFilter'; [string]$GroupDetails = 'Device excluded by group filter. Not a member of any DeviceFilterIncludeGroups group.' }
                if ($GroupReason) {
                    if ($null -ne $DeviceFilterAddReport) { & $DeviceFilterAddReport -Target ([string]$Item.deviceName) -OldValue $(if ($Item.userId -and $CurrentUpn) { $CurrentUpn } else { 'No.CurrentPrimaryUser' }) -NewValue 'N/A' -Action $GroupReason -Details $GroupDetails -ReportDeviceId $Item.id }
                    continue
                }
                # PowerShell 7 can return the enrollment date as DateTime and Windows PowerShell returns text. MinValue means unknown
                [datetime]$EnrolledUtc  = [datetime]::MinValue
                $Enrolled               = $Item.enrolledDateTime
                if ($Enrolled -is [datetime]) { $EnrolledUtc = $Enrolled.ToUniversalTime() } elseif (-not $Enrolled -or -not [datetime]::TryParse([string]$Enrolled, [System.Globalization.CultureInfo]::InvariantCulture, $UtcStyles, [ref]$EnrolledUtc)) { $EnrolledUtc = [datetime]::MinValue }
                [bool]$InClearGroup     = $null -ne $ClearIds -and $ClearIds.Contains($EntraId)
                if ($InClearGroup) { $Counts.Clear++ }
                $Counts.Selected++
                $SelectedDevices.Add([IntuneDeviceLite]@{
                        id              = [string]$Item.id; deviceName = [string]$Item.deviceName; operatingSystem = [string]$Item.operatingSystem
                        azureADDeviceId = $EntraId; userId = [string]$Item.userId; userPrincipalName = $CurrentUpn
                        enrolledUtc     = $EnrolledUtc; inClearGroup = $InClearGroup
                    })
            }
        }.GetNewClosure()
        try {
            $null   = Invoke-MgGraphRequestSingle -GraphRunProfile 'beta' -GraphMethod 'GET' -GraphObject 'deviceManagement/managedDevices' `
                -GraphProperties 'id,deviceName,operatingSystem,AzureAdDeviceId,userId,userPrincipalName,enrolledDateTime' -GraphFilters $GraphFilterString `
                -GraphPageProcessor $DevicePageProcessor -GraphMaxRetry $DeviceFilterGraphMaxRetry -GraphWaitTime $DeviceFilterGraphWaitTime -GraphBaseUri $DeviceFilterGraphBaseURL -GraphFailOnIncompleteResult
        }
        catch {
            Write-Error "Failed to get the managed devices: $($_.Exception.Message)"
            throw
        }
        Write-Verbose "Device scope: retrieved $($Counts.Retrieved) devices, $($Counts.Selected) in scope, $($Counts.Clear) of them in a clear group"
        if ($Counts.Retrieved -eq 0) { Write-Warning "No managed devices were found for the filter" }
        return , $SelectedDevices.ToArray()
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
function Select-DevicesToProcess {
<#
.SYNOPSIS
    Selects the devices that get a sign-in lookup, and reports every device that keeps its current primary user (or gets none) with the reason.
.DESCRIPTION
    Applies the first matching rule:
    1. Clear groups: ignore grace, queue primary user removal in every Prod mode or report Correct-NoPrimaryUser if already unassigned.
    2. ProdNew: skip devices marked Processed in DeviceState (Skipped-DeviceStateCompleted).
    3. Grace: use enrollment date or DeviceState first-seen time, protect missing dates, and clamp future dates (Skipped-EnrollmentDateMissing or Skipped-EnrollmentGracePeriod).
    4. ProdAll with DevicesToProcessLockManual: keep and lock manual changes (Skipped-ManualChangeLocked, Skipped-ManualUserChanged or Skipped-ManualUserRemoved).
    5. DevicesToProcessKeepUserFilter: preserve matching primary users (Skipped-ProtectedPrimaryUser).
    Returns Devices for sign-in lookup and ClearDevices for primary user removal.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version, based on the numbered rules of the earlier version.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false, HelpMessage = "Managed devices from Get-ManagedDevicesInScope to select from. Default is none")]
        [object[]]$DevicesToProcessDevices      = @(),

        [Parameter(Mandatory = $true, HelpMessage = "Effective run mode (ProdInitial, ProdNew or ProdAll)")]
        [ValidateSet('ProdInitial', 'ProdNew', 'ProdAll')]
        [string]$DevicesToProcessRunMode,

        [Parameter(Mandatory = $false, HelpMessage = "DeviceState store. Default is none, which runs without DeviceState")]
        [hashtable]$DevicesToProcessStore,

        [Parameter(Mandatory = $false, HelpMessage = "Filter from ConvertTo-NameFilter of primary users that keep their primary user. Default is none")]
        [regex]$DevicesToProcessKeepUserFilter  = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Days a newly enrolled device keeps its primary user, 0 disables the grace period. Default is 0")]
        [ValidateRange(0, 30)]
        [int]$DevicesToProcessGracePeriod       = 0,

        [Parameter(Mandatory = $false, HelpMessage = "ProdAll only: keep and lock a primary user that was changed manually (true), or correct it (false). Default is true")]
        [bool]$DevicesToProcessLockManual       = $true,

        [Parameter(Mandatory = $true, HelpMessage = "Report scriptblock that records each outcome and optionally saves DeviceState")]
        [scriptblock]$DevicesToProcessAddReport
    )

    Begin {
        [datetime]$Now                                          = [datetime]::UtcNow
        [System.Globalization.DateTimeStyles]$UtcStyles         = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        [System.Collections.Generic.List[object]]$Selected      = [System.Collections.Generic.List[object]]::new()
        [System.Collections.Generic.List[object]]$ClearDevices  = [System.Collections.Generic.List[object]]::new()
        [hashtable]$Skipped                                     = @{ Clear = 0; State = 0; Grace = 0; Manual = 0; Protected = 0 }
    }

    Process {
        foreach ($Device in $DevicesToProcessDevices) {
            # The DeviceState record of the device. ProdInitial starts from an empty DeviceState, so it only uses the record for the grace period
            $StateRecord            = $null
            if ($null -ne $DevicesToProcessStore -and $Device.id) { [string]$StateId = ([string]$Device.id).ToLowerInvariant(); $StateRecord = $DevicesToProcessStore.Partitions[$StateId.Substring(0, 1)].devices[$StateId] }
            $Record                 = if ($DevicesToProcessRunMode -ne 'ProdInitial') { $StateRecord } else { $null }
            # The enrollment grace period, from the enrollment date, otherwise from the first time DeviceState saw the device
            [string]$GraceDetails   = ''
            if ($DevicesToProcessGracePeriod -gt 0) {
                [datetime]$GraceStartUtc    = [datetime]::MinValue
                [string]$GraceSource        = 'Intune enrollment date'
                if ($Device.enrolledUtc -gt [datetime]::MinValue) { $GraceStartUtc = $Device.enrolledUtc }
                elseif ($null -ne $DevicesToProcessStore) {
                    $GraceSource    = 'first seen in DeviceState'
                    if ($null -eq $StateRecord -or -not [datetime]::TryParse([string]$StateRecord.firstSeenUtc, [System.Globalization.CultureInfo]::InvariantCulture, $UtcStyles, [ref]$GraceStartUtc)) { $GraceStartUtc = [datetime]::MinValue }
                    if ($GraceStartUtc -le [datetime]::MinValue) { $GraceStartUtc = $Now }
                }
                else { $GraceDetails = 'Enrollment date and first-seen tracking unavailable. Current assignment preserved.' }
                if (-not $GraceDetails) {
                    # Clock skew can give a future enrollment date, and the grace period is never longer than configured
                    if ($GraceStartUtc -gt $Now) { $GraceStartUtc = $Now }
                    [datetime]$GraceEndUtc  = $GraceStartUtc.AddDays($DevicesToProcessGracePeriod)
                    if ($Now -lt $GraceEndUtc) { $GraceDetails = "Enrollment grace period active. Until: $($GraceEndUtc.ToString('u')); source: $GraceSource. Current assignment preserved." }
                }
            }

            # 1. Clear group devices never continue to the sign-in lookup, and every Prod mode removes their primary user
            if ($Device.inClearGroup) {
                $Skipped.Clear++
                if ($Device.userId) { $ClearDevices.Add($Device) } else { & $DevicesToProcessAddReport -Target $Device.deviceName -OldValue 'No.CurrentPrimaryUser' -NewValue 'N/A' -Action 'Correct-NoPrimaryUser' -Details 'Device is in a clear group and has no primary user. No changes needed.' -ReportDeviceId $Device.id }
                continue
            }
            # 2. ProdNew skips devices that are already Processed
            if ($DevicesToProcessRunMode -eq 'ProdNew' -and $null -ne $Record -and $Record.completed) {
                $Skipped.State++
                & $DevicesToProcessAddReport -Target $Device.deviceName -OldValue $Device.userPrincipalName -NewValue 'N/A' -Action 'Skipped-DeviceStateCompleted' -Details 'Device already processed in DeviceState. ProdNew preserves the current assignment.' -ReportDeviceId $Device.id
                continue
            }
            # 3. Devices in the enrollment grace period keep their primary user
            if ($GraceDetails) {
                $Skipped.Grace++
                [string]$GraceAction = if ($GraceStartUtc -eq [datetime]::MinValue) { 'Skipped-EnrollmentDateMissing' } else { 'Skipped-EnrollmentGracePeriod' }
                & $DevicesToProcessAddReport -Target $Device.deviceName -OldValue $Device.userPrincipalName -NewValue 'N/A' -Action $GraceAction -Details $GraceDetails -StateDeviceId $Device.id -StateUserId $Device.userId
                continue
            }
            # 4. ProdAll with DevicesToProcessLockManual keeps and locks a primary user that was changed manually after the script set it
            if ($DevicesToProcessRunMode -eq 'ProdAll' -and $DevicesToProcessLockManual -and $null -ne $Record) {
                [string]$ManualDetails  = ''
                [string]$ManualAction = 'Skipped-ManualChangeLocked'
                if ($Record.locked) { $ManualDetails = 'DeviceState record locked after an earlier manual change. Current assignment preserved.' }
                elseif ($Record.baselineUserId -and -not $Record.baselineUserId.Equals([string]$Device.userId, [StringComparison]::OrdinalIgnoreCase)) {
                    if ($Device.userId) { $ManualAction = 'Skipped-ManualUserChanged'; $ManualDetails = 'Primary user changed manually. Current assignment preserved; DeviceState record locked.' }
                    else { $ManualAction = 'Skipped-ManualUserRemoved'; $ManualDetails = 'Primary user removed manually. Device remains unassigned; DeviceState record locked.' }
                }
                if ($ManualDetails) {
                    $Skipped.Manual++
                    & $DevicesToProcessAddReport -Target $Device.deviceName -OldValue $Device.userPrincipalName -NewValue 'N/A' -Action $ManualAction -Details $ManualDetails -StateDeviceId $Device.id -StateUserId $Device.userId
                    continue
                }
            }
            # 5. Protected primary users keep their primary user
            if ($null -ne $DevicesToProcessKeepUserFilter -and $Device.userId -and $Device.userPrincipalName -and $DevicesToProcessKeepUserFilter.IsMatch([string]$Device.userPrincipalName)) {
                $Skipped.Protected++
                & $DevicesToProcessAddReport -Target $Device.deviceName -OldValue $Device.userPrincipalName -NewValue 'N/A' -Action 'Skipped-ProtectedPrimaryUser' -Details 'Current primary user matches DeviceFilterKeepUsers. Assignment preserved.' -StateDeviceId $Device.id -StateUserId $Device.userId
                continue
            }
            $Selected.Add($Device)
        }
        Write-Verbose "Selected $($Selected.Count) of $(@($DevicesToProcessDevices).Count) devices for the sign-in lookup. Clear group: $($Skipped.Clear) ($($ClearDevices.Count) to clear), already Processed: $($Skipped.State), grace period: $($Skipped.Grace), manual change: $($Skipped.Manual), protected: $($Skipped.Protected)"
        return [PSCustomObject]@{ Devices = $Selected.ToArray(); ClearDevices = $ClearDevices.ToArray() }
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
function Invoke-GraphSignInLookup {
<#
.SYNOPSIS
    Streams the sign-ins of one rule from Microsoft Graph to a page processor, in chunks, and returns the number of sign-ins.
.DESCRIPTION
    A quick check for one sign-in in the last day skips the full lookup when the rule has no recent sign-ins. The time range is then split in chunks of GraphLookupChunkDays days, one request series per chunk.
    On a very large tenant the skip token of a request expires before all pages are read, and a restart does not help, because it reads the same pages again. A chunk that fails that way is split in
    half and tried again, down to a minimum of 60 minutes. The rows of a chunk are counted into a new tally (GraphLookupOnChunkStart) that is only kept when the whole chunk succeeded (GraphLookupOnChunkDone), so a failed
    chunk never leaves partial counts. Any other failure, or a chunk that can not be split further, throws.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Sign-in rule from Get-PrimaryUserCandidates")]
        [PSCustomObject]$GraphLookupRule,

        [Parameter(Mandatory = $true, HelpMessage = "Start of the sign-in time range (UTC)")]
        [datetime]$GraphLookupStartTime,

        [Parameter(Mandatory = $true, HelpMessage = "End of the sign-in time range (UTC)")]
        [datetime]$GraphLookupEndTime,

        [Parameter(Mandatory = $true, HelpMessage = "Scriptblock that receives each page of sign-ins as an array")]
        [scriptblock]$GraphLookupPageProcessor,

        [Parameter(Mandatory = $true, HelpMessage = "Scriptblock that is called before each chunk is fetched, to start a new tally for the chunk")]
        [scriptblock]$GraphLookupOnChunkStart,

        [Parameter(Mandatory = $true, HelpMessage = "Scriptblock that is called when a chunk has been fetched completely, to keep the tally of the chunk")]
        [scriptblock]$GraphLookupOnChunkDone,

        [Parameter(Mandatory = $false, HelpMessage = "Chunk size in days. Default is 1")]
        [ValidateRange(1, 90)]
        [int]$GraphLookupChunkDays  = 1,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for failed requests. Default is 3")]
        [ValidateRange(1, 10)]
        [int]$GraphLookupMaxRetry   = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Wait time in milliseconds between throttled requests. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$GraphLookupWaitTime   = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Graph host of the cloud. Default is 'https://graph.microsoft.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$GraphLookupBaseUri = 'https://graph.microsoft.com'
    )

    [string]$Properties                                 = 'id,createdDateTime,userPrincipalName,userId,deviceDetail'
    [string]$TimeFormat                                 = 'yyyy-MM-ddTHH:mm:ssZ'
    [int]$MinChunkMinutes                               = 60        # A chunk is never split below this size
    [int]$QuickCheckDays                                = 1         # Window of the quick existence check before the full lookup
    [int]$PageSize                                      = 999               # Maximum page size of auditLogs/signIns
    # Quick existence check of the last QuickCheckDays
    try {
        $QuickCheck = Invoke-MgGraphRequestSingle -GraphRunProfile 'beta' -GraphMethod 'GET' -GraphObject 'auditLogs/signIns' -GraphProperties 'id' `
            -GraphFilters "createdDateTime ge $($GraphLookupEndTime.AddDays(-$QuickCheckDays).ToString($TimeFormat)) and $($GraphLookupRule.GraphFilter)" -GraphPageSize 1 -GraphSkipPagination $true -GraphMaxRetry 1 -GraphWaitTime $GraphLookupWaitTime -GraphBaseUri $GraphLookupBaseUri
        # Early exit: no recent sign-ins for this rule
        if (@($QuickCheck).Count -eq 0 -or $null -eq $QuickCheck) { Write-Verbose "No recent $($GraphLookupRule.Name) sign-ins in Graph"; return [long]0 }
    }
    catch { Write-Verbose "The quick check of $($GraphLookupRule.Name) sign-ins failed, so the full lookup is tried: $($_.Exception.Message)" }

    [long]$Total                                        = 0
    # The chunks to fetch. A chunk that is too large is split in half and replaces itself in the list
    [System.Collections.Generic.List[object]]$Chunks    = [System.Collections.Generic.List[object]]::new()
    [datetime]$ChunkStart                               = $GraphLookupStartTime
    while ($ChunkStart -lt $GraphLookupEndTime) {
        [datetime]$ChunkEnd = if ($ChunkStart.AddDays($GraphLookupChunkDays) -gt $GraphLookupEndTime) { $GraphLookupEndTime } else { $ChunkStart.AddDays($GraphLookupChunkDays) }
        $Chunks.Add(@($ChunkStart, $ChunkEnd))
        $ChunkStart         = $ChunkEnd
    }
    [int]$Index                                         = 0
    while ($Index -lt $Chunks.Count) {
        [datetime]$From = $Chunks[$Index][0]
        [datetime]$To   = $Chunks[$Index][1]
        [string]$Filter = "createdDateTime ge $($From.ToString($TimeFormat)) and createdDateTime lt $($To.ToString($TimeFormat)) and $($GraphLookupRule.GraphFilter)"
        Write-Verbose "Fetching $($GraphLookupRule.Name) sign-ins from $($From.ToString($TimeFormat)) to $($To.ToString($TimeFormat))"
        & $GraphLookupOnChunkStart
        try {
            [long]$ChunkCount   = [long](Invoke-MgGraphRequestSingle -GraphRunProfile 'beta' -GraphMethod 'GET' -GraphObject 'auditLogs/signIns' -GraphProperties $Properties -GraphFilters $Filter `
                    -GraphPageSize $PageSize -GraphPageProcessor $GraphLookupPageProcessor -GraphMaxRetry $GraphLookupMaxRetry -GraphWaitTime $GraphLookupWaitTime -GraphBaseUri $GraphLookupBaseUri -GraphFailOnIncompleteResult)
            & $GraphLookupOnChunkDone
            $Total += $ChunkCount
            $Index++
        }
        catch {
            # The skip token of a very large chunk expires before all pages are read. The partial counts of the chunk are dropped (GraphLookupOnChunkStart starts a new tally), and the chunk is split in half
            if ($_.Exception.Message -notmatch 'Incomplete Graph result|[Ss]kip token' -or ($To - $From).TotalMinutes -lt (2 * $MinChunkMinutes)) { throw }
            [datetime]$Middle   = $From.AddSeconds([Math]::Floor(($To - $From).TotalSeconds / 2))
            Write-Verbose "The $($GraphLookupRule.Name) sign-ins from $($From.ToString($TimeFormat)) to $($To.ToString($TimeFormat)) are too many for one Graph request. Splitting the time range in two."
            $Chunks.RemoveAt($Index)
            $Chunks.InsertRange($Index, [object[]]@(, @($From, $Middle)) + [object[]]@(, @($Middle, $To)))
        }
    }
    return $Total
}
function Get-PrimaryUserCandidates {
<#
.SYNOPSIS
    Finds the most frequent or most recent eligible sign-in user of each device, from Log Analytics or Microsoft Graph.
.DESCRIPTION
    Builds a sign-in rule for each operating system. Android, iOS and macOS use non-interactive app sign-ins, Windows uses interactive Windows sign-ins, and Windows Fallback uses non-interactive Intune Windows Agent sign-ins. Each rule has a Graph filter and KQL query, with the lookup adding the time range. Log Analytics summarizes sign-ins per device and user.
    Reads Log Analytics first when connected, then falls back to Graph on failure, incomplete results or no sign-ins. Both sources count sign-ins, newest time, UPN and user ID, and apply the user filters. Rules without matching devices are skipped. Windows Fallback runs only when no interactive Windows sign-ins are found.
    MostFrequentSignIn selects each device's top user by sign-in count, breaking ties by newest sign-in then lowest user key; candidates must meet UserCandidateMinSignInCount and UserCandidateSignInThreshold. MostRecentSignIn selects the user from the newest eligible sign-in, breaking timestamp ties by lowest user key; the count and confidence thresholds do not apply. DeviceSignIns is retained for the report.
    UserCandidateOutcomes receives rejection actions and details by Intune device ID. Filter diagnostics are committed only with successful source lookups and Graph chunks, so retries do not inflate counts.
    Throws if every rule lookup fails, so failures are not mistaken for no sign-ins.
.OUTPUTS
    Dictionary of PrimaryUserCandidateLite by Entra device ID.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Managed devices to find a primary user candidate for")]
        [object[]]$UserCandidateDevices,

        [Parameter(Mandatory = $false, HelpMessage = "Operating systems in scope (All, Windows, Android, iOS, macOS). Default is All")]
        [ValidateSet('All', 'Windows', 'Android', 'iOS', 'macOS')]
        [string[]]$UserCandidateOperatingSystems        = @('All'),

        [Parameter(Mandatory = $true, HelpMessage = "App IDs with the keys Android, iOS, macOS, Windows and Windows_Fallback")]
        [hashtable]$UserCandidateAppIds,

        [Parameter(Mandatory = $true, HelpMessage = "Start of the sign-in time range (UTC)")]
        [datetime]$UserCandidateStartTime,

        [Parameter(Mandatory = $true, HelpMessage = "End of the sign-in time range (UTC)")]
        [datetime]$UserCandidateEndTime,

        [Parameter(Mandatory = $false, HelpMessage = "Select the most frequent or most recent eligible sign-in user. Default is MostFrequentSignIn")]
        [ValidateSet('MostFrequentSignIn', 'MostRecentSignIn')]
        [string]$UserCandidateSelection          = 'MostFrequentSignIn',

        [Parameter(Mandatory = $false, HelpMessage = "Receives rejection actions and details by Intune device ID")]
        [hashtable]$UserCandidateOutcomes = @{},

        [Parameter(Mandatory = $false, HelpMessage = "Records run-level source fallback warnings separately from device results")]
        [scriptblock]$UserCandidateAddReport = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Filter from ConvertTo-NameFilter: only these users can be a candidate. Default is none (all)")]
        [regex]$UserCandidateIncludeUserFilter          = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Filter from ConvertTo-NameFilter: these users can not be a candidate. Exclusions take precedence. Default is none")]
        [regex]$UserCandidateExcludeUserFilter          = $null,

        [Parameter(Mandatory = $false, HelpMessage = "Minimum number of sign-ins of the candidate. Default is 5")]
        [ValidateRange(1, 1000)]
        [int]$UserCandidateMinSignInCount               = 5,

        [Parameter(Mandatory = $false, HelpMessage = "Minimum share of the sign-ins of the device, in percent, for the candidate. Default is 50")]
        [ValidateRange(1, 100)]
        [int]$UserCandidateSignInThreshold              = 50,

        [Parameter(Mandatory = $false, HelpMessage = "List that receives one summary line for each rule, so the caller can show it. A function that returns data must not write output. Default is none")]
        [System.Collections.Generic.List[string]]$UserCandidateSummaryLines,

        [Parameter(Mandatory = $false, HelpMessage = "Log Analytics connection from Get-LogAnalyticsConnection. Default is none, which uses Microsoft Graph only")]
        [PSCustomObject]$UserCandidateLogAnalyticsConnection,

        [Parameter(Mandatory = $true, HelpMessage = "KQL template with the tokens <Table>, <AppId> and <OperatingSystem>")]
        [ValidateNotNullOrEmpty()]
        [string]$UserCandidateLogAnalyticsSignInKql,

        [Parameter(Mandatory = $true, HelpMessage = "Log Analytics table with the interactive sign-ins")]
        [ValidateNotNullOrEmpty()]
        [string]$UserCandidateLogAnalyticsInteractiveTable,

        [Parameter(Mandatory = $true, HelpMessage = "Log Analytics table with the non-interactive sign-ins")]
        [ValidateNotNullOrEmpty()]
        [string]$UserCandidateLogAnalyticsNonInteractiveTable,

        [Parameter(Mandatory = $false, HelpMessage = "Chunk size in days for Log Analytics. Default is 7")]
        [ValidateRange(0, 365)]
        [int]$UserCandidateLogAnalyticsChunkDays        = 7,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum seconds to wait for one Log Analytics request. Default is 600")]
        [ValidateRange(10, 3600)]
        [int]$UserCandidateLogAnalyticsTimeoutSec       = 600,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for Log Analytics requests. Default is 3")]
        [ValidateRange(1, 10)]
        [int]$UserCandidateLogAnalyticsMaxRetry         = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Wait time in milliseconds before a throttled Log Analytics request is retried. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$UserCandidateLogAnalyticsWaitTime         = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Use the Log Analytics search endpoint for the non-interactive table. Default is false")]
        [bool]$UserCandidateLogAnalyticsUseSearchApi    = $false,

        [Parameter(Mandatory = $false, HelpMessage = "Chunk size in days for Graph sign-ins. A chunk with too many sign-ins is split automatically. Default is 1")]
        [ValidateRange(1, 90)]
        [int]$UserCandidateGraphChunkDays               = 1,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for Graph requests. Default is 3")]
        [ValidateRange(1, 10)]
        [int]$UserCandidateGraphMaxRetry                = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Wait time in milliseconds between throttled Graph requests. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$UserCandidateGraphWaitTime                = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Graph host of the cloud. Default is 'https://graph.microsoft.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$UserCandidateGraphBaseUri              = 'https://graph.microsoft.com'
    )

    Begin {
        # The devices to count, and their operating systems
        [System.Collections.Generic.HashSet[string]]$EligibleIds    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        [System.Collections.Generic.HashSet[string]]$WindowsIds     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        [System.Collections.Generic.HashSet[string]]$DeviceOsNames  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        [hashtable]$DevicesByEntraId = @{}
        foreach ($Device in $UserCandidateDevices) {
            if ([string]::IsNullOrWhiteSpace([string]$Device.azureADDeviceId)) { continue }
            [string]$EntraId = [string]$Device.azureADDeviceId
            if (-not $DevicesByEntraId.ContainsKey($EntraId)) { $DevicesByEntraId[$EntraId] = [System.Collections.Generic.List[object]]::new() }
            $DevicesByEntraId[$EntraId].Add($Device)
            [void]$EligibleIds.Add([string]$Device.azureADDeviceId)
            [void]$DeviceOsNames.Add([string]$Device.operatingSystem)
            if ($Device.operatingSystem -eq 'Windows') { [void]$WindowsIds.Add([string]$Device.azureADDeviceId) }
        }
        # All counted devices: Entra device ID, then user key, to a SignInUserTally
        $Tally                                                      = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        [hashtable]$Diagnostics = @{}
        [hashtable]$LookupFailures = @{}
        # Counts a page of sign-ins into a tally. Only eligible devices and users that pass the filters are counted, and the UPN and user ID come from the newest sign-in.
        # A Graph row is one sign-in. A summarized Log Analytics row already holds the sign-ins of one device and user in signInCount, which is added instead of 1.
        # Returns the number of sign-ins in the page. It is a scriptblock and not a function, so the page processor closures can call it
        $AddCounts                                                  = {
            param($SignIns, $CountTally, $CountIds, $IncludeFilter, $ExcludeFilter, [bool]$Summarized, $CountDiagnostics)
            [System.Globalization.DateTimeStyles]$Styles    = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
            [datetime]$SignInTime                           = [datetime]::MinValue
            [long]$PageSignIns                              = 0
            [int]$Weight                                    = 1
            foreach ($SignIn in $SignIns) {
                if ($Summarized) { $Weight = [int]$SignIn.signInCount }
                $PageSignIns += $Weight
                [string]$DeviceId   = [string]$SignIn.deviceDetail.deviceId
                if (-not $CountIds.Contains($DeviceId)) { continue }
                if (-not $CountDiagnostics.ContainsKey($DeviceId)) { $CountDiagnostics[$DeviceId] = @{ Seen = 0; Excluded = 0; NotIncluded = 0; MissingIdentity = 0 } }
                $Stats = $CountDiagnostics[$DeviceId]
                $Stats.Seen += $Weight
                [string]$UserId     = [string]$SignIn.userId
                [string]$Upn        = ConvertTo-CleanUserPrincipalName -UserPrincipalName $SignIn.userPrincipalName -UserId $UserId
                if ([string]::IsNullOrEmpty($Upn) -and [string]::IsNullOrEmpty($UserId)) { $Stats.MissingIdentity += $Weight; continue }
                if ($Upn) {
                    if ($null -ne $ExcludeFilter -and $ExcludeFilter.IsMatch($Upn)) { $Stats.Excluded += $Weight; continue }
                    if ($null -ne $IncludeFilter -and -not $IncludeFilter.IsMatch($Upn)) { $Stats.NotIncluded += $Weight; continue }
                }
                elseif ($null -ne $IncludeFilter) { $Stats.NotIncluded += $Weight; continue }
                if (-not [datetime]::TryParse([string]$SignIn.createdDateTime, [System.Globalization.CultureInfo]::InvariantCulture, $Styles, [ref]$SignInTime)) { $SignInTime = [datetime]::MinValue }
                [string]$UserKey    = if ($UserId) { $UserId.ToLowerInvariant() } else { $Upn.ToLowerInvariant() }
                $DeviceUsers        = $null
                if (-not $CountTally.TryGetValue($DeviceId, [ref]$DeviceUsers)) {
                    $DeviceUsers    = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
                    $CountTally[$DeviceId] = $DeviceUsers
                }
                $UserTally          = $null
                if (-not $DeviceUsers.TryGetValue($UserKey, [ref]$UserTally)) {
                    $UserTally  = [SignInUserTally]::new()
                    $UserTally.LastSeen = [datetime]::MinValue
                    $DeviceUsers[$UserKey] = $UserTally
                }
                $UserTally.Count += $Weight
                if ($SignInTime -gt $UserTally.LastSeen -or [string]::IsNullOrEmpty($UserTally.UserPrincipalName)) {
                    $UserTally.LastSeen = $SignInTime
                    $UserTally.UserPrincipalName = $Upn
                    $UserTally.UserId = $UserId
                }
            }
            return $PageSignIns
        }
    }

    Process {
        # Build the sign-in rules of the operating systems in scope. The Windows Fallback rule belongs to the Windows scope
        [string]$NonInteractive                                         = "signInEventTypes/any(t: t eq 'nonInteractiveUser')"
        [System.Collections.Specialized.OrderedDictionary]$Definitions  = [ordered]@{
            'Android'           = @{ AppId = $UserCandidateAppIds['Android'];       Interactive = $false; OsPrefix = 'Android'; GraphEvent = $NonInteractive }
            'iOS'   = @{ AppId = $UserCandidateAppIds['iOS'];           Interactive = $false; OsPrefix = 'iOS'; GraphEvent = $NonInteractive }
            'macOS' = @{ AppId = $UserCandidateAppIds['macOS'];         Interactive = $false; OsPrefix = 'MacOs';   GraphEvent = $NonInteractive }
            'Windows'           = @{ AppId = $UserCandidateAppIds['Windows'];       Interactive = $true;  OsPrefix = 'Windows'; GraphEvent = 'isInteractive eq true' }
            'Windows Fallback'  = @{ AppId = $UserCandidateAppIds['Windows_Fallback']; Interactive = $false; OsPrefix = 'Windows'; GraphEvent = $NonInteractive }
        }
        [bool]$AllOperatingSystems                                      = $UserCandidateOperatingSystems.Count -eq 0 -or $UserCandidateOperatingSystems -contains 'All'
        [System.Collections.Generic.List[object]]$Rules                 = [System.Collections.Generic.List[object]]::new()
        foreach ($RuleName in $Definitions.Keys) {
            $Definition         = $Definitions[$RuleName]
            [string]$ScopeName  = if ($RuleName -eq 'Windows Fallback') { 'Windows' } else { $RuleName }
            if (-not $AllOperatingSystems -and $UserCandidateOperatingSystems -notcontains $ScopeName) { continue }
            [string]$Table      = if ($Definition.Interactive) { $UserCandidateLogAnalyticsInteractiveTable } else { $UserCandidateLogAnalyticsNonInteractiveTable }
            $Rules.Add([PSCustomObject]@{
                    Name        = $RuleName
                    DeviceOs    = $ScopeName
                    Interactive = [bool]$Definition.Interactive
                    IsFallback  = [bool]($RuleName -eq 'Windows Fallback')
                    GraphFilter = "appId eq '$($Definition.AppId)' and status/errorCode eq 0 and deviceDetail/isManaged eq true and $($Definition.GraphEvent) and startsWith(deviceDetail/operatingSystem,'$($Definition.OsPrefix)')"
                    Kql         = $UserCandidateLogAnalyticsSignInKql.Replace('<Table>', $Table).Replace('<AppId>', [string]$Definition.AppId).Replace('<OperatingSystem>', $Definition.OsPrefix)
                })
        }

        # Count the sign-ins of each rule, from Log Analytics and otherwise from Graph
        [int]$RulesRun                                                  = 0
        [int]$RulesFailed                                               = 0
        foreach ($Rule in $Rules) {
            # Early exit: there are no devices of this operating system, so there is nothing to look up
            if (-not $DeviceOsNames.Contains([string]$Rule.DeviceOs)) { Write-Verbose "Skipping $($Rule.Name): there are no $($Rule.DeviceOs) devices"; continue }
            [System.Collections.Generic.HashSet[string]]$RuleIds    = $EligibleIds
            if ($Rule.IsFallback) {
                # The fallback rule is only needed when there are no interactive Windows sign-ins at all
                [bool]$HasInteractiveSignIns    = $false
                foreach ($Id in $WindowsIds) { if ($Tally.ContainsKey($Id)) { $HasInteractiveSignIns = $true; break } }
                if ($HasInteractiveSignIns) { Write-Verbose "Skipping $($Rule.Name): interactive Windows sign-ins were found"; continue }
                $RuleIds                        = $WindowsIds
            }
            $RuleTally                                              = $null
            [string]$Source                                         = ''
            [long]$RuleSignIns                                      = 0
            $RulesRun++
            foreach ($SourceName in @('Log Analytics', 'Graph')) {
                if ($SourceName -eq 'Log Analytics' -and $null -eq $UserCandidateLogAnalyticsConnection) { continue }
                # Log Analytics returns a chunk only when it is complete, so it counts straight into the attempt tally. Graph counts each chunk into its own tally, which is merged only when the chunk succeeded
                $AttemptTally               = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
                # Log Analytics rows are summarized per device and user, and SignIns adds up their signInCount, so the Log Analytics total is in sign-ins and not in rows
                [bool]$Summarized           = $SourceName -eq 'Log Analytics'
                [hashtable]$AttemptDiagnostics = @{}
                [hashtable]$ChunkHolder     = @{ Tally = $AttemptTally; SignIns = [long]0; Diagnostics = $AttemptDiagnostics }
                [scriptblock]$PageProcessor = {
                    param($Page)
                    $ChunkHolder.SignIns += & $AddCounts @($Page) $ChunkHolder.Tally $RuleIds $UserCandidateIncludeUserFilter $UserCandidateExcludeUserFilter $Summarized $ChunkHolder.Diagnostics
                }.GetNewClosure()
                [scriptblock]$OnChunkStart  = {
                    $ChunkHolder.Tally = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    $ChunkHolder.Diagnostics = @{}
                }.GetNewClosure()
                [scriptblock]$OnChunkDone   = {
                    foreach ($Id in $ChunkHolder.Diagnostics.Keys) {
                        if (-not $AttemptDiagnostics.ContainsKey($Id)) { $AttemptDiagnostics[$Id] = @{ Seen = 0; Excluded = 0; NotIncluded = 0; MissingIdentity = 0 } }
                        foreach ($Key in 'Seen', 'Excluded', 'NotIncluded', 'MissingIdentity') { $AttemptDiagnostics[$Id][$Key] += $ChunkHolder.Diagnostics[$Id][$Key] }
                    }
                    foreach ($DeviceEntry in $ChunkHolder.Tally.GetEnumerator()) {
                        $Target = $null
                        if (-not $AttemptTally.TryGetValue($DeviceEntry.Key, [ref]$Target)) { $AttemptTally[$DeviceEntry.Key] = $DeviceEntry.Value; continue }
                        foreach ($UserEntry in $DeviceEntry.Value.GetEnumerator()) {
                            $Existing   = $null
                            if (-not $Target.TryGetValue($UserEntry.Key, [ref]$Existing)) { $Target[$UserEntry.Key] = $UserEntry.Value; continue }
                            $Existing.Count += $UserEntry.Value.Count
                            if ($UserEntry.Value.LastSeen -gt $Existing.LastSeen) { $Existing.LastSeen = $UserEntry.Value.LastSeen; $Existing.UserPrincipalName = $UserEntry.Value.UserPrincipalName; $Existing.UserId = $UserEntry.Value.UserId }
                        }
                    }
                    $ChunkHolder.Tally = $null
                }.GetNewClosure()
                try {
                    if ($SourceName -eq 'Log Analytics') {
                        $RuleSignIns    = [long](Invoke-LogAnalyticsQueryRest `
                            -LogAnalyticsWorkspaceId $UserCandidateLogAnalyticsConnection.WorkspaceId -LogAnalyticsAccessToken $UserCandidateLogAnalyticsConnection.AccessToken -LogAnalyticsEndpoint $UserCandidateLogAnalyticsConnection.Endpoint `
                            -LogAnalyticsQuery $Rule.Kql -LogAnalyticsStartTime $UserCandidateStartTime -LogAnalyticsEndTime $UserCandidateEndTime -LogAnalyticsChunkDays $UserCandidateLogAnalyticsChunkDays `
                            -LogAnalyticsTimeoutSec $UserCandidateLogAnalyticsTimeoutSec -LogAnalyticsMaxRetry $UserCandidateLogAnalyticsMaxRetry -LogAnalyticsWaitTime $UserCandidateLogAnalyticsWaitTime `
                            -LogAnalyticsUseSearchApi:($UserCandidateLogAnalyticsUseSearchApi -and -not $Rule.Interactive) -LogAnalyticsPageProcessor $PageProcessor -LogAnalyticsFailOnIncompleteResult)
                        if ($RuleSignIns -gt 0) { $RuleSignIns = [long]$ChunkHolder.SignIns }
                    }
                    else {
                        $RuleSignIns    = Invoke-GraphSignInLookup -GraphLookupRule $Rule -GraphLookupStartTime $UserCandidateStartTime -GraphLookupEndTime $UserCandidateEndTime -GraphLookupPageProcessor $PageProcessor -GraphLookupOnChunkStart $OnChunkStart -GraphLookupOnChunkDone $OnChunkDone `
                            -GraphLookupChunkDays $UserCandidateGraphChunkDays -GraphLookupMaxRetry $UserCandidateGraphMaxRetry -GraphLookupWaitTime $UserCandidateGraphWaitTime -GraphLookupBaseUri $UserCandidateGraphBaseUri
                    }
                    if ($RuleSignIns -gt 0) { $RuleTally = $AttemptTally; $Source = $SourceName; $LookupFailures.Remove([string]$Rule.DeviceOs); break }
                    if ($SourceName -eq 'Log Analytics') {
                        if ($null -ne $UserCandidateAddReport) { & $UserCandidateAddReport -Target $Rule.Name -Action 'Warning-SignInSourceFallback' -Details "Preferred sign-in source unavailable or empty. Using Microsoft Graph. Rule: $($Rule.Name)." -Scope Run }
                        Write-Warning "Log Analytics returned no $($Rule.Name) sign-ins. Trying Microsoft Graph instead."
                    }
                }
                catch {
                    if ($SourceName -eq 'Log Analytics') {
                        if ($null -ne $UserCandidateAddReport) { & $UserCandidateAddReport -Target $Rule.Name -Action 'Warning-SignInSourceFallback' -Details "Preferred sign-in source unavailable or empty. Using Microsoft Graph. Rule: $($Rule.Name)." -Scope Run }
                        Write-Warning "Log Analytics lookup of $($Rule.Name) sign-ins failed. Trying Microsoft Graph instead: $($_.Exception.Message)"
                    }
                    else {
                        $RulesFailed++
                        $LookupFailures[[string]$Rule.DeviceOs] = "Sign-in lookup failed. Rule: $($Rule.Name); error: $($_.Exception.Message)"
                        Write-Warning "Graph lookup of $($Rule.Name) sign-ins failed, so $($Rule.Name) devices get no candidate: $($_.Exception.Message)"
                    }
                }
            }
            if ($null -eq $RuleTally) { Write-Verbose "No $($Rule.Name) sign-ins found"; continue }
            foreach ($Id in $AttemptDiagnostics.Keys) { $Diagnostics[$Id] = $AttemptDiagnostics[$Id] }
            foreach ($Entry in $RuleTally.GetEnumerator()) { $Tally[$Entry.Key] = $Entry.Value }
            Write-Verbose "Counted $RuleSignIns $($Rule.Name) sign-ins from $Source for $($RuleTally.Count) devices"
            if ($null -ne $UserCandidateSummaryLines) { $UserCandidateSummaryLines.Add("${Source}: retrieved $RuleSignIns $($Rule.Name) sign-ins, counted for $($RuleTally.Count) devices") }
        }
        # Preserve device-specific reasons before a total lookup failure aborts reconciliation
        foreach ($Device in $UserCandidateDevices) {
            [string]$Id = [string]$Device.azureADDeviceId
            [string]$Action = 'Skipped-NoSignIns'
            [string]$Details = 'No eligible sign-ins found in the configured time range and sign-in rules.'
            if ([string]::IsNullOrWhiteSpace($Id)) { $Action = 'Skipped-MissingEntraDeviceId'; $Details = 'Device has no Entra device ID. Sign-ins cannot be matched.' }
            elseif (-not $Definitions.Contains([string]$Device.operatingSystem)) { $Action = 'Skipped-UnsupportedOperatingSystem'; $Details = "No sign-in rule configured for operating system: $($Device.operatingSystem). Assignment preserved." }
            elseif ($LookupFailures.ContainsKey([string]$Device.operatingSystem)) { $Action = 'Failed-SignInLookup'; $Details = $LookupFailures[[string]$Device.operatingSystem] }
            elseif ($Diagnostics.ContainsKey($Id) -and -not $Tally.ContainsKey($Id)) {
                $Stats = $Diagnostics[$Id]
                if ($Stats.Excluded + $Stats.NotIncluded -gt 0) {
                    $Action = 'Skipped-UserFilter'
                    $Details = "No eligible users remain. Sign-ins: $($Stats.Seen); excluded: $($Stats.Excluded); not included: $($Stats.NotIncluded); missing identity: $($Stats.MissingIdentity)."
                }
                else {
                    $Action = 'Skipped-MissingSignInIdentity'
                    $Details = "No usable sign-in user identity found. Sign-ins: $($Stats.Seen); missing identity: $($Stats.MissingIdentity)."
                }
            }
            $UserCandidateOutcomes[[string]$Device.id] = [PSCustomObject]@{ Action = $Action; Details = $Details }
        }
        if ($RulesRun -gt 0 -and $RulesFailed -eq $RulesRun) { throw "The sign-in lookup failed for all $RulesRun rules in both Log Analytics and Microsoft Graph." }

        # Select each device's candidate using the requested strategy and a stable user-key tie-breaker
        $Candidates                                                     = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($DeviceEntry in $Tally.GetEnumerator()) {
            [int]$TotalSignIns  = 0
            $LeaderKey          = $null
            $Leader             = $null
            foreach ($UserEntry in $DeviceEntry.Value.GetEnumerator()) {
                $User       = $UserEntry.Value
                $TotalSignIns += $User.Count
                [bool]$Wins = $null -eq $Leader
                if (-not $Wins) {
                    if ($UserCandidateSelection -eq 'MostRecentSignIn') {
                        if ($User.LastSeen -ne $Leader.LastSeen) { $Wins = $User.LastSeen -gt $Leader.LastSeen } else { $Wins = [string]::CompareOrdinal($UserEntry.Key, $LeaderKey) -lt 0 }
                    }
                    elseif ($User.Count -ne $Leader.Count) { $Wins = $User.Count -gt $Leader.Count } elseif ($User.LastSeen -ne $Leader.LastSeen) { $Wins = $User.LastSeen -gt $Leader.LastSeen } else { $Wins = [string]::CompareOrdinal($UserEntry.Key, $LeaderKey) -lt 0 }
                }
                if ($Wins) { $Leader = $User; $LeaderKey = $UserEntry.Key }
            }
            if ($null -eq $Leader) { continue }
            [string]$RejectionAction = ''
            [string]$RejectionDetails = ''
            if ($UserCandidateSelection -eq 'MostFrequentSignIn') {
                if ($Leader.Count -lt $UserCandidateMinSignInCount) { $RejectionAction = 'Skipped-InsufficientSignInCount'; $RejectionDetails = "Candidate sign-in count below minimum. Actual: $($Leader.Count); required: $UserCandidateMinSignInCount." }
                elseif (100.0 * $Leader.Count / $TotalSignIns -lt $UserCandidateSignInThreshold) { $RejectionAction = 'Skipped-InsufficientSignInPercentage'; $RejectionDetails = "Candidate sign-in share below minimum. Actual: $([math]::Round(100.0 * $Leader.Count / $TotalSignIns, 2))%; required: $UserCandidateSignInThreshold%; sign-ins: $($Leader.Count)/$TotalSignIns." }
            }
            if ($RejectionAction) {
                foreach ($Device in $DevicesByEntraId[$DeviceEntry.Key]) { $UserCandidateOutcomes[[string]$Device.id] = [PSCustomObject]@{ Action = $RejectionAction; Details = $RejectionDetails } }
                continue
            }
            $Candidates[$DeviceEntry.Key] = [PrimaryUserCandidateLite]@{ PrimaryUserCandidate = $Leader.UserPrincipalName; UserId = $Leader.UserId; SignInCount = $Leader.Count; DeviceSignIns = $TotalSignIns }
        }
        Write-Verbose "Found $($Candidates.Count) primary user candidates for $($EligibleIds.Count) devices ($($Tally.Count) devices had sign-ins)"
        return , $Candidates
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
function Set-PrimaryUsers {
<#
.SYNOPSIS
    Compares the current primary user of each device with its sign-in candidate, then sets the new primary users and removes the primary user of the clear group devices.
.DESCRIPTION
    Compares each device with its candidate. Missing candidates use SetUserCandidateOutcomes, or Skipped-NoSignIns. Missing UPNs are Skipped-CandidateMissingUPN and missing user IDs are Failed-CandidateMissingUserId. Matching IDs are Correct-PrimaryUser even if the UPN changed. Other errors are Failed-DeviceProcessing, unless DeviceState has failed.
    Failed-SignInLookup is report-only and does not update DeviceState. ReportDeviceId tracks terminal results separately from state persistence.
    Every change requires ShouldProcess approval. Preview reports whatif-PrimaryUserSet/Clear; a declined action outside what-if reports Skipped-ActionDeclined. Neither sends a change.
    Sends approved assignments and removals in separate Graph batch series. Reports Success-PrimaryUserSet, Success-PrimaryUserCleared, Failed-AssignmentSet, Failed-AssignmentClear or Failed-AssignmentNoResult. Success means Graph accepted the request; production does not verify it by read-back. Accepted assignments are saved in DeviceState, removals are not.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Selected devices to compare with the candidates")]
        [AllowEmptyCollection()]
        [object[]]$SetUserDevices,

        [Parameter(Mandatory = $false, HelpMessage = "Clear group devices whose primary user is removed. Default is none")]
        [AllowEmptyCollection()]
        [object[]]$SetUserClearDevices  = @(),

        [Parameter(Mandatory = $true, HelpMessage = "Primary user candidates by Entra device ID from Get-PrimaryUserCandidates")]
        [System.Collections.Generic.Dictionary[string, object]]$SetUserCandidates,

        [Parameter(Mandatory = $false, HelpMessage = "How candidates were selected. Default is MostFrequentSignIn")]
        [ValidateSet('MostFrequentSignIn', 'MostRecentSignIn')]
        [string]$SetUserCandidateSelection = 'MostFrequentSignIn',

        [Parameter(Mandatory = $false, HelpMessage = "Candidate rejection actions and details by Intune device ID")]
        [hashtable]$SetUserCandidateOutcomes = @{},

        [Parameter(Mandatory = $false, HelpMessage = "DeviceState store. Default is none")]
        [hashtable]$SetUserStore,

        [Parameter(Mandatory = $true, HelpMessage = "Report scriptblock that records each outcome and optionally saves DeviceState")]
        [scriptblock]$SetUserAddReport,

        [Parameter(Mandatory = $false, HelpMessage = "Only report what would change and send nothing. Default is false")]
        [switch]$SetUserPreviewOnly,

        [Parameter(Mandatory = $false, HelpMessage = "Wait time in milliseconds between throttled requests. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$SetUserGraphWaitTime      = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for failed requests. Default is 3")]
        [ValidateRange(1, 10)]
        [int]$SetUserGraphMaxRetry      = 10,

        [Parameter(Mandatory = $false, HelpMessage = "Minimum milliseconds between primary-user Graph batch requests. Default is 1000")]
        [ValidateRange(0, 60000)]
        [int]$SetUserGraphBatchIntervalMilliseconds = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Graph host of the cloud. Default is 'https://graph.microsoft.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$SetUserGraphBaseUri    = 'https://graph.microsoft.com'
    )

    Begin {
        [System.Collections.Generic.List[object]]$Changes   = [System.Collections.Generic.List[object]]::new()
        [System.Collections.Generic.List[object]]$Approved  = [System.Collections.Generic.List[object]]::new()
    }

    Process {
        # Compare. Clear group devices lose their primary user, the other devices get their candidate when it differs from the current primary user
        foreach ($ClearDevice in $SetUserClearDevices) { $Changes.Add([PSCustomObject]@{ DeviceId = [string]$ClearDevice.id; DeviceName = [string]$ClearDevice.deviceName; Action = 'Clear'; UserId = ''; UserUPN = ''; CurrentUserUPN = [string]$ClearDevice.userPrincipalName; Confidence = '' }) }
        foreach ($Device in $SetUserDevices) {
            [string]$CurrentUserId  = [string]$Device.userId
            [string]$CurrentUpn     = if ($CurrentUserId -and $Device.userPrincipalName) { [string]$Device.userPrincipalName } else { 'No.CurrentPrimaryUser' }
            try {
                $Candidate                  = $null
                # Early exit: no candidate means no eligible sign-ins or, for MostFrequentSignIn, too few or too scattered sign-ins
                if ([string]::IsNullOrEmpty($Device.azureADDeviceId) -or -not $SetUserCandidates.TryGetValue([string]$Device.azureADDeviceId, [ref]$Candidate)) {
                    $Outcome = $SetUserCandidateOutcomes[[string]$Device.id]
                    [string]$NoCandidateAction = if ($null -ne $Outcome) { $Outcome.Action } else { 'Skipped-NoSignIns' }
                    [string]$NoCandidateDetails = if ($null -ne $Outcome) { $Outcome.Details } else { 'No eligible sign-ins found in the configured time range and sign-in rules.' }
                    if ($NoCandidateAction -eq 'Failed-SignInLookup') {
                        & $SetUserAddReport -Target $Device.deviceName -OldValue $CurrentUpn -NewValue 'N/A' -Action $NoCandidateAction -Details $NoCandidateDetails -ReportDeviceId $Device.id
                    }
                    else { & $SetUserAddReport -Target $Device.deviceName -OldValue $CurrentUpn -NewValue 'N/A' -Action $NoCandidateAction -Details $NoCandidateDetails -StateDeviceId $Device.id -StateUserId $CurrentUserId }
                    Write-Verbose "Device: $($Device.deviceName) - no primary user candidate found"
                    continue
                }
                [string]$CandidateUpn       = ([string]$Candidate.PrimaryUserCandidate).Trim()
                if ([string]::IsNullOrWhiteSpace($CandidateUpn)) {
                    [string]$NoUpnValue = if ($SetUserCandidateSelection -eq 'MostRecentSignIn') { 'No.MostRecentUser' } else { 'No.MostFrequentUser' }
                    & $SetUserAddReport -Target $Device.deviceName -OldValue $CurrentUpn -NewValue $NoUpnValue -Action 'Skipped-CandidateMissingUPN' -Details 'Selected candidate has no UPN. Assignment not attempted.' -StateDeviceId $Device.id -StateUserId $CurrentUserId
                    continue
                }
                [string]$CandidateUserId    = [string]$Candidate.UserId
                if ([string]::IsNullOrEmpty($CandidateUserId)) {
                    & $SetUserAddReport -Target $Device.deviceName -OldValue $CurrentUpn -NewValue $CandidateUpn -Action 'Failed-CandidateMissingUserId' -Details 'Selected candidate has no Entra user ID. Assignment not attempted.' -StateDeviceId $Device.id -StateUserId $CurrentUserId
                    Write-Warning "Candidate '$CandidateUpn' has no user ID in the sign-in logs of device $($Device.deviceName)"
                    continue
                }
                # Compare IDs so renamed UPNs still match
                if ($CurrentUserId -and $CandidateUserId.Equals($CurrentUserId, [StringComparison]::OrdinalIgnoreCase)) {
                    & $SetUserAddReport -Target $Device.deviceName -OldValue $CurrentUpn -NewValue $CandidateUpn -Action 'Correct-PrimaryUser' -Details 'Primary user matches the selected candidate. No changes needed.' -StateDeviceId $Device.id -StateUserId $CurrentUserId
                    continue
                }
                Write-Verbose "Device: $($Device.deviceName) - needs primary user $CandidateUpn instead of $CurrentUpn"
                # Selection is included only for devices that need an assignment
                [string]$Confidence         = if ($SetUserCandidateSelection -eq 'MostRecentSignIn') { 'most recent' } else { 'most frequent' }
                $Changes.Add([PSCustomObject]@{ DeviceId = [string]$Device.id; DeviceName = [string]$Device.deviceName; Action = 'Set'; UserId = $CandidateUserId; UserUPN = $CandidateUpn; CurrentUserUPN = $CurrentUpn; Confidence = $Confidence })
            }
            catch {
                # A failed DeviceState checkpoint is fatal, any other error only fails this device
                if ($null -ne $SetUserStore -and $SetUserStore.Failure) { throw }
                & $SetUserAddReport -Target $Device.deviceName -OldValue $CurrentUpn -NewValue 'FailedDuringProcessing' -Action 'Failed-DeviceProcessing' -Details "Device evaluation failed. Error: $($_.Exception.Message)" -StateDeviceId $Device.id -StateUserId $CurrentUserId
                Write-Warning "Failed to compare device $($Device.deviceName): $($_.Exception.Message)"
            }
        }
        Write-Verbose "Compare: $($Changes.Count) devices need a change, $(@($SetUserClearDevices).Count) of them lose their primary user"
        # Early exit: nothing to change
        if ($Changes.Count -eq 0) { Write-Verbose 'No primary user changes are needed'; return }

        # 2. Approve each change. The preview short-circuits, so it never prompts or prints one "What if" line per device
        foreach ($Change in $Changes) {
            [string]$Text   = if ($Change.Action -eq 'Set') { "Set primary user to $($Change.UserUPN)" } else { 'Remove the primary user' }
            if (-not $SetUserPreviewOnly -and $PSCmdlet.ShouldProcess("Device $($Change.DeviceName)", $Text)) { $Approved.Add($Change) }
            else {
                [string]$NewValue   = if ($Change.Action -eq 'Set') { $Change.UserUPN } else { 'No.PrimaryUser' }
                [bool]$IsPreview = $SetUserPreviewOnly -or $WhatIfPreference
                [string]$WhatIfAction = if (-not $IsPreview) { 'Skipped-ActionDeclined' } elseif ($Change.Action -eq 'Set') { 'whatif-PrimaryUserSet' } else { 'whatif-PrimaryUserClear' }
                [string]$PreviewDetails = if (-not $IsPreview) { 'Change declined through ShouldProcess. No assignment request sent.' } elseif ($Change.Action -eq 'Set') { "Would assign the selected candidate as primary user. Selection: $($Change.Confidence)." } else { 'Would remove primary user. Device is in a clear group.' }
                & $SetUserAddReport -Target $Change.DeviceName -OldValue $Change.CurrentUserUPN -NewValue $NewValue -Action $WhatIfAction -Details $PreviewDetails -ReportDeviceId $Change.DeviceId
            }
        }

        # 3. Send one batch series for the sets and one for the removals, and report the result of each device
        foreach ($Action in 'Set', 'Clear') {
            $Group          = @($Approved | Where-Object { $_.Action -eq $Action })
            if ($Group.Count -eq 0) { continue }
            Write-Verbose "Sending $($Group.Count) $Action changes with Graph batch requests"
            $BatchResults   = $null
            [string]$BatchErrorText = ''
            try {
                if ($Action -eq 'Set') {
                    $BatchResults   = Invoke-MgGraphRequestBatch -GraphObjects @($Group | ForEach-Object { [PSCustomObject]@{ id = $_.DeviceId; body = @{ '@odata.id' = "$SetUserGraphBaseUri/beta/users/$($_.UserId)" } } }) `
                        -GraphObject 'deviceManagement/managedDevices' -GraphQuery '/users/$ref' -GraphMethod POST -GraphTreatAlreadyExistsAsSuccess -GraphRunProfile 'beta' -Confirm:$false -GraphWaitTime $SetUserGraphWaitTime -GraphMaxRetry $SetUserGraphMaxRetry -GraphBatchIntervalMilliseconds $SetUserGraphBatchIntervalMilliseconds -GraphBaseUri $SetUserGraphBaseUri
                }
                else {
                    $BatchResults   = Invoke-MgGraphRequestBatch -GraphObjects @($Group | ForEach-Object { [PSCustomObject]@{ id = $_.DeviceId } }) `
                        -GraphObject 'deviceManagement/managedDevices' -GraphQuery '/users/$ref' -GraphMethod DELETE -GraphTreatNotFoundAsSuccess -GraphRunProfile 'beta' -Confirm:$false -GraphWaitTime $SetUserGraphWaitTime -GraphMaxRetry $SetUserGraphMaxRetry -GraphBatchIntervalMilliseconds $SetUserGraphBatchIntervalMilliseconds -GraphBaseUri $SetUserGraphBaseUri
                }
            }
            catch { $BatchErrorText = $_.Exception.Message; Write-Warning "The $Action batch failed: $BatchErrorText" }
            foreach ($Change in $Group) {
                $Result = $null
                if ($BatchResults -and $BatchResults.TryGetValue($Change.DeviceId, [ref]$Result) -and $Result.Success) {
                    if ($Action -eq 'Set') { & $SetUserAddReport -Target $Change.DeviceName -OldValue $Change.CurrentUserUPN -NewValue $Change.UserUPN -Action 'Success-PrimaryUserSet' -Details "Graph accepted primary user assignment. Selection: $($Change.Confidence)." -StateDeviceId $Change.DeviceId -StateUserId $Change.UserId } else { & $SetUserAddReport -Target $Change.DeviceName -OldValue $Change.CurrentUserUPN -NewValue 'No.PrimaryUser' -Action 'Success-PrimaryUserCleared' -Details 'Graph accepted primary user removal. Device is in a clear group.' -ReportDeviceId $Change.DeviceId }
                }
                else {
                    [bool]$MissingResponse = -not $BatchErrorText -and ($null -eq $Result -or ($null -ne $Result.PSObject.Properties['ResponseMissing'] -and $Result.ResponseMissing))
                    [string]$FailureAction = if ($MissingResponse) { 'Failed-AssignmentNoResult' } else { "Failed-Assignment$Action" }
                    [string]$ErrorText  = if ($BatchErrorText) { $BatchErrorText } elseif ($null -ne $Result) { [string]$Result.Message } else { 'No result returned from the Graph batch' }
                    [string]$NewValue   = if ($Action -eq 'Set') { $Change.UserUPN } else { 'No.PrimaryUser' }
                    [string]$FailureDetails = if ($MissingResponse) {
                        [string]$Operation = if ($Action -eq 'Set') { 'assignment' } else { 'removal' }
                        if ($null -eq $Result) { "Primary user $Operation failed. No response returned." } else { "Primary user $Operation failed. Response missing, duplicated or malformed." }
                    } elseif ($Action -eq 'Set') { "Primary user assignment failed. Error: $ErrorText" } else { "Primary user removal failed. Error: $ErrorText" }
                    & $SetUserAddReport -Target $Change.DeviceName -OldValue $Change.CurrentUserUPN -NewValue $NewValue -Action $FailureAction -Details $FailureDetails -ReportDeviceId $Change.DeviceId
                    Write-Warning "Failed to $($Action.ToLower()) the primary user of device $($Change.DeviceName): $ErrorText"
                }
            }
        }
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
function Invoke-PrimaryUserDiagnostics {
<#
.SYNOPSIS
    Runs the diagnostic run modes: TestAccess, TestSingleDevice or ReadOnlyDrift.
.DESCRIPTION
    TestAccess checks Microsoft Graph, configured clear groups, Log Analytics and DeviceState. Correct-, Warning-, Skipped- and Failed- results use Test or Group scope and never increase device totals. Checks continue after failures. Permission to remove a primary user is not tested, because doing so would change a device.
    TestSingleDevice reassigns the existing primary user of the first eligible Windows device and verifies the write. It never assigns a different user. With -DiagUseDeviceState, it also writes and reads a temporary record, then attempts to restore the exact original JSON. Errors are reported together after verification and restore are attempted.
    ReadOnlyDrift reports whether each device has no baseline, matches its DeviceState baseline, or differs from it. Drift compares the current primary user with the last user set or confirmed by the script, not with current sign-in data. Locked records are identified because ProdAll preserves them.
    Each mode writes a summary line and returns no data.
.NOTES
    Author:  @MrTbone_se (T-bone Granheden)
    Version: 1.0

    Version History:
    1.0 - Initial version
#>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory = $true, HelpMessage = "Diagnostic run mode: TestAccess, TestSingleDevice or ReadOnlyDrift")]
        [ValidateSet('TestAccess', 'TestSingleDevice', 'ReadOnlyDrift')]
        [string]$DiagRunMode,

        [Parameter(Mandatory = $true, HelpMessage = "Report scriptblock that records the outcome of each check")]
        [scriptblock]$DiagAddReport,

        [Parameter(Mandatory = $false, HelpMessage = "DeviceState store. Required for ReadOnlyDrift: TestAccess fails its DeviceState check without it. Default is none")]
        [hashtable]$DiagStore,

        [Parameter(Mandatory = $false, HelpMessage = "TestSingleDevice and ReadOnlyDrift: managed devices from Get-ManagedDevicesInScope. Default is none")]
        [AllowEmptyCollection()]
        [object[]]$DiagDevices                  = @(),

        [Parameter(Mandatory = $false, HelpMessage = "TestSingleDevice: filter from ConvertTo-NameFilter of protected primary users that are not used for the test. Default is none")]
        [regex]$DiagKeepUserFilter              = $null,

        [Parameter(Mandatory = $false, HelpMessage = "TestSingleDevice: also verify that the DeviceState record is written and restored. Default is false")]
        [bool]$DiagUseDeviceState               = $false,

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: authentication parameters of the Graph sign-in, also used for the Log Analytics token. Default is none")]
        [hashtable]$DiagAuthParams              = @{},

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: Microsoft Entra cloud environment (Global, USGov, USGovDoD, China, Germany). Default is Global")]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China', 'Germany')]
        [string]$DiagAuthEnvironment            = 'Global',

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: use device code flow for an interactive sign-in. Default is false")]
        [bool]$DiagAuthUseDeviceCode            = $false,

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: object IDs or exact display names of the clear groups, each checked on its own. Default is empty, which skips the check")]
        [string[]]$DiagClearPrimaryUserGroups   = @(),

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: end of the sign-in time range (UTC), the Log Analytics checks read the last day before it. Default is now")]
        [datetime]$DiagEndTime                  = [datetime]::UtcNow,

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: Log Analytics Workspace ID. Empty skips the Log Analytics checks. Default is empty")]
        [string]$DiagLogAnalyticsWorkspaceId    = '',

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: Log Analytics tables to read one row from. Default is none")]
        [string[]]$DiagLogAnalyticsTables       = @(),

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: use the search endpoint for tables on the Basic or Auxiliary plan. Default is false")]
        [bool]$DiagLogAnalyticsUseSearchApi     = $false,

        [Parameter(Mandatory = $false, HelpMessage = "TestAccess: maximum seconds to wait for one Log Analytics request. Default is 600")]
        [ValidateRange(10, 3600)]
        [int]$DiagLogAnalyticsTimeoutSec        = 600,

        [Parameter(Mandatory = $false, HelpMessage = "Maximum retry attempts for failed requests. Default is 3")]
        [ValidateRange(1, 10)]
        [int]$DiagGraphMaxRetry                 = 3,

        [Parameter(Mandatory = $false, HelpMessage = "Wait time in milliseconds between throttled requests. Default is 1000")]
        [ValidateRange(100, 5000)]
        [int]$DiagGraphWaitTime                 = 1000,

        [Parameter(Mandatory = $false, HelpMessage = "Graph host of the cloud. Default is 'https://graph.microsoft.com'")]
        [ValidatePattern('^https://[^/]+$')]
        [string]$DiagGraphBaseUri               = 'https://graph.microsoft.com'
    )

    Begin {
        if ($DiagRunMode -eq 'ReadOnlyDrift' -and $null -eq $DiagStore) { throw 'ReadOnlyDrift requires DeviceState.' }
    }

    Process {
        switch ($DiagRunMode) {
            'TestAccess' {
                [System.Collections.Generic.List[string]]$Failures  = [System.Collections.Generic.List[string]]::new()
                # Runs one check, reports it, and collects a failure. The check returns a short detail text, or throws
                $RunCheck                                           = {
                    param([string]$Target, [string]$OldValue, [scriptblock]$Check, [string]$Scope = 'Test')
                    try {
                        $CheckResult = & $Check
                        & $DiagAddReport -Target $Target -OldValue $OldValue -NewValue 'Readable' -Action $CheckResult.Action -Details $CheckResult.Details -Scope $Scope
                    }
                    catch {
                        $Failures.Add("${Target}: $($_.Exception.Message)")
                        & $DiagAddReport -Target $Target -OldValue $OldValue -NewValue 'FailedDuringProcessing' -Action 'Failed-AccessCheck' -Details "Access check failed. Error: $($_.Exception.Message)" -Scope $Scope
                        Write-Warning "The access check of $Target failed: $($_.Exception.Message)"
                    }
                }

                # 1. Microsoft Graph reads. The scopes were verified at sign-in, this proves that the data can really be read
                foreach ($GraphCheck in @(
                        @{ Name = 'Graph managedDevices'; Uri = "$DiagGraphBaseUri/beta/deviceManagement/managedDevices?`$top=1&`$select=id" }
                        @{ Name = 'Graph auditLogs/signIns'; Uri = "$DiagGraphBaseUri/beta/auditLogs/signIns?`$top=1&`$select=id" }
                        @{ Name = 'Graph groups'; Uri = "$DiagGraphBaseUri/v1.0/groups?`$top=1&`$select=id" }
                        @{ Name = 'Graph users'; Uri = "$DiagGraphBaseUri/v1.0/users?`$top=1&`$select=id" })) {
                    [string]$CheckUri   = $GraphCheck.Uri
                    & $RunCheck $GraphCheck.Name 'N/A' { $null = Invoke-MgGraphRequestStrict -GraphUri $CheckUri -GraphMaxRetry 2 -GraphWaitTime $DiagGraphWaitTime; [PSCustomObject]@{ Action = 'Correct-GraphAccess'; Details = "Microsoft Graph access verified. Resource: $($GraphCheck.Name)." } }
                }

                # 2. Each clear group: a GUID is the object ID, other text must be the exact display name of one group. The first page of members shows whether it has devices
                foreach ($ClearGroupEntry in $DiagClearPrimaryUserGroups) {
                    if ([string]::IsNullOrWhiteSpace($ClearGroupEntry)) { continue }
                    [string]$ClearGroup = $ClearGroupEntry.Trim()
                    & $RunCheck "Clear group $ClearGroup" $ClearGroup {
                        [guid]$ParsedGuid   = [guid]::Empty
                        if ([guid]::TryParse($ClearGroup, [ref]$ParsedGuid)) {
                            [string]$GroupId    = $ParsedGuid.ToString()
                            $null               = Invoke-MgGraphRequestStrict -GraphUri "$DiagGraphBaseUri/v1.0/groups/${GroupId}?`$select=id" -GraphWaitTime $DiagGraphWaitTime
                        }
                        else {
                            [string]$Filter     = [uri]::EscapeDataString("displayName eq '$($ClearGroup.Replace("'", "''"))'")
                            $Response           = Invoke-MgGraphRequestStrict -GraphUri "$DiagGraphBaseUri/v1.0/groups?`$filter=$Filter&`$select=id,displayName&`$top=2" -GraphWaitTime $DiagGraphWaitTime
                            $Found              = @(@($Response.value) | Where-Object { $null -ne $_ -and [string]$_.displayName -ieq $ClearGroup })
                            if ($Found.Count -eq 0) { throw "'$ClearGroup' matches no group display name. Use the group object ID or the exact display name." }
                            if ($Found.Count -gt 1) { throw "'$ClearGroup' matches $($Found.Count) groups with that display name. Use the group object ID instead." }
                            [string]$GroupId    = [string]$Found[0].id
                        }
                        $Members            = Invoke-MgGraphRequestStrict -GraphUri "$DiagGraphBaseUri/v1.0/groups/$GroupId/transitiveMembers?`$select=id&`$top=999" -GraphWaitTime $DiagGraphWaitTime
                        [int]$DeviceCount   = @(@($Members.value) | Where-Object { $null -ne $_ -and $_.'@odata.type' -eq '#microsoft.graph.device' }).Count
                        if ($DeviceCount -eq 0) {
                            Write-Warning "The clear group '$ClearGroup' has no device members on the first page of members."
                            [PSCustomObject]@{ Action = 'Warning-GroupNoDevices'; Details = 'Clear group resolved. No devices found on the first member page.' }
                        }
                        else { [PSCustomObject]@{ Action = 'Correct-GroupAccess'; Details = "Clear group access verified. Devices on first page: $DeviceCount." } }
                    } 'Group'
                }

                # 3. Log Analytics: connection, then one row from each table
                if ([string]::IsNullOrWhiteSpace($DiagLogAnalyticsWorkspaceId)) { & $DiagAddReport -Target 'Log Analytics' -OldValue 'N/A' -NewValue 'Not used' -Action 'Skipped-LogAnalyticsDisabled' -Details 'Log Analytics not configured. Microsoft Graph used for sign-ins.' -Scope Test }
                else {
                    [hashtable]$AccessState = @{ Connection = $null }
                    & $RunCheck 'Log Analytics workspace' 'N/A' {
                        $AccessState.Connection = Get-LogAnalyticsConnection -LogAnalyticsConAuthParams $DiagAuthParams -LogAnalyticsConAuthEnv $DiagAuthEnvironment -LogAnalyticsConUseDeviceCode $DiagAuthUseDeviceCode -LogAnalyticsConWorkspaceID $DiagLogAnalyticsWorkspaceId
                        [PSCustomObject]@{ Action = 'Correct-LogAnalyticsAccess'; Details = 'Log Analytics workspace access verified. Token acquired.' }
                    }
                    $Connection             = $AccessState.Connection
                    foreach ($Table in $DiagLogAnalyticsTables) {
                        if ($null -eq $Connection) { break }
                        [string]$TableName  = $Table
                        try {
                            $Rows   = Invoke-LogAnalyticsQueryRest -LogAnalyticsWorkspaceId $Connection.WorkspaceId -LogAnalyticsAccessToken $Connection.AccessToken -LogAnalyticsEndpoint $Connection.Endpoint `
                                -LogAnalyticsQuery "$TableName | take 1" -LogAnalyticsStartTime $DiagEndTime.AddDays(-1) -LogAnalyticsEndTime $DiagEndTime -LogAnalyticsTimeoutSec $DiagLogAnalyticsTimeoutSec `
                                -LogAnalyticsMaxRetry $DiagGraphMaxRetry -LogAnalyticsWaitTime $DiagGraphWaitTime -LogAnalyticsUseSearchApi:$DiagLogAnalyticsUseSearchApi
                            if (@($Rows).Count -gt 0) { & $DiagAddReport -Target "Log Analytics $TableName" -OldValue 'N/A' -NewValue 'Readable' -Action 'Correct-LogAnalyticsData' -Details 'Log Analytics table access verified. One row retrieved.' -Scope Test }
                            else {
                                & $DiagAddReport -Target "Log Analytics $TableName" -OldValue 'N/A' -NewValue 'No readable data' -Action 'Warning-LogAnalyticsEmpty' -Details 'No Log Analytics rows found in the last day. Microsoft Graph used for missing sign-ins.' -Scope Test
                                Write-Warning "Log Analytics table $TableName has no rows in the last day, Microsoft Graph is used instead."
                            }
                        }
                        catch {
                            & $DiagAddReport -Target "Log Analytics $TableName" -OldValue 'N/A' -NewValue 'Not readable' -Action 'Warning-LogAnalyticsFallback' -Details "Log Analytics table unreadable. Microsoft Graph used instead. Error: $($_.Exception.Message)" -Scope Test
                            Write-Warning "Log Analytics table $TableName can not be read, Microsoft Graph is used instead: $($_.Exception.Message)"
                        }
                    }
                }

                # 4. DeviceState variables
                if ($null -eq $DiagStore) {
                    [string]$NoStoreMessage = 'There is no DeviceState to test: the Automation variable commands are unavailable or all 16 DeviceState variables are absent.'
                    $Failures.Add("DeviceState: $NoStoreMessage")
                    & $DiagAddReport -Target 'DeviceState' -OldValue 'N/A' -NewValue 'Unavailable' -Action 'Failed-DeviceStateUnavailable' -Details 'DeviceState test unavailable. Automation commands or all 16 variables are missing.' -Scope Test
                    Write-Warning $NoStoreMessage
                }
                else {
                    try { Invoke-DeviceState -DeviceStateAction Test -DeviceStateStore $DiagStore -DeviceStateAddReport $DiagAddReport }
                    catch {
                        $Failures.Add("DeviceState: $($_.Exception.Message)")
                        & $DiagAddReport -Target 'DeviceState' -Action 'Failed-AccessCheck' -Details "Access check failed. Error: $($_.Exception.Message)" -Scope Test
                    }
                }

                # The run never ends with an error here: every failed check is listed together and is also in the report as Failed
                if ($Failures.Count -gt 0) { Write-Warning "TestAccess finished with $($Failures.Count) failed check(s):$([Environment]::NewLine)$($Failures -join [Environment]::NewLine)" } else { Write-Output 'TestAccess passed: all checks succeeded (warnings, if any, are in the report).' }
            }
            'TestSingleDevice' {
                $Selected = $null
                try {
                # 1. Select the test device: the first eligible device by ID
                $Selected                                           = $null
                foreach ($Device in @($DiagDevices | Sort-Object -Property id)) {
                    if ($Device.operatingSystem -ne 'Windows' -or -not $Device.userId) { continue }
                    if ($null -ne $DiagKeepUserFilter -and (-not $Device.userPrincipalName -or $DiagKeepUserFilter.IsMatch([string]$Device.userPrincipalName))) { continue }
                    $Selected   = $Device
                    break
                }
                if ($null -eq $Selected) { throw 'TestSingleDevice found no eligible Windows device with a current primary user in the filtered scope (excluding protected accounts).' }
                [string]$DeviceId                                   = $Selected.id
                Write-Output "TestSingleDevice selected '$($Selected.deviceName)' [$DeviceId]."
                # Early exit: only preview the test
                if (-not $PSCmdlet.ShouldProcess("Device $($Selected.deviceName) [$DeviceId]", 'Reapply the current primary user and temporarily verify and restore DeviceState')) {
                    [string]$TestAction = if ($WhatIfPreference) { 'whatif-PrimaryUserTest' } else { 'Skipped-ActionDeclined' }
                    [string]$TestDetails = if ($WhatIfPreference) { 'Would reapply current primary user and verify available DeviceState, then restore its original value.' } else { 'Change declined through ShouldProcess. No assignment request sent.' }
                    & $DiagAddReport -Target $Selected.deviceName -OldValue '' -NewValue '' -Action $TestAction -Details $TestDetails -Scope Test -ReportDeviceId $Selected.id
                    return
                }

                $ErrorActionPreference                              = 'Stop'
                # Reads the primary user ID of the device. Refuses an ambiguous device
                $GetAssignment                                      = {
                    $Response   = Invoke-MgGraphRequestStrict -GraphUri "$DiagGraphBaseUri/beta/deviceManagement/managedDevices/$DeviceId/users?`$select=id"
                    if ($null -eq $Response -or -not $Response.PSObject.Properties['value']) { throw "Invalid primary user response for device '$DeviceId'." }
                    $Users      = @($Response.value)
                    if ($Users.Count -gt 1) { throw "Device '$DeviceId' has multiple primary users, refusing the test." }
                    if ($Users.Count -eq 0) { return '' }
                    return [string]$Users[0].id
                }
                # Graph relationship writes are eventually consistent, so poll VerifyAttempts times with VerifyIntervalSec pauses
                [int]$VerifyAttempts                                = 12
                [int]$VerifyIntervalSec                             = 5
                $WaitForAssignment                                  = {
                    param([string]$ExpectedUserId)
                    for ($Attempt = 0; $Attempt -lt $VerifyAttempts; $Attempt++) {
                        if ((& $GetAssignment) -eq $ExpectedUserId) { return }
                        if ($Attempt -lt $VerifyAttempts - 1) { Start-Sleep -Seconds $VerifyIntervalSec }
                    }
                    throw "Primary user verification timed out for '$DeviceId', expected '$ExpectedUserId'."
                }

                # 2. Prepare the roundtrip
                $DeviceCheck                                        = Invoke-MgGraphRequestStrict -GraphWaitTime $DiagGraphWaitTime -GraphUri "$DiagGraphBaseUri/beta/deviceManagement/managedDevices/${DeviceId}?`$select=id,operatingSystem"
                if ($DeviceCheck.operatingSystem -ne 'Windows') { throw 'TestSingleDevice requires a Windows test device.' }
                [string]$OriginalUserId                             = & $GetAssignment
                if (-not $OriginalUserId) { throw 'The selected device no longer has a primary user, refusing the test.' }
                [string]$VariableName                               = ''
                $OriginalJson                                       = $null
                $TemporaryJson                                      = $null
                if ($DiagUseDeviceState) {
                    [string]$VariableName   = $DiagStore.VariablePrefix + $DeviceId.Substring(0, 1).ToLowerInvariant()
                    $OriginalJson           = Get-AutomationVariable -Name $VariableName -ErrorAction Stop
                    $Document               = ConvertFrom-Json -InputObject $OriginalJson -ErrorAction Stop
                    $Document.devices | Add-Member -MemberType NoteProperty -Name $DeviceId.ToLowerInvariant() -Force -Value ([PSCustomObject]@{
                            status  = 'TestSingleDevice'; userId = $OriginalUserId; evaluatedUtc = [datetime]::UtcNow.ToString('o'); completed = $false
                        })
                    $TemporaryJson          = ConvertTo-Json -InputObject $Document -Depth 6 -Compress -ErrorAction Stop
                    if ($TemporaryJson.Length -gt 1048576) { throw "The temporary DeviceState exceeds the character limit for '$VariableName'." }
                    Write-Warning "TestSingleDevice reapplies primary user '$OriginalUserId' to device '$DeviceId' and temporarily changes '$VariableName'. A stopped job can prevent the restore. Do not run concurrent writers."
                }
                else { Write-Warning "TestSingleDevice reapplies primary user '$OriginalUserId' to device '$DeviceId'. DeviceState is unavailable, so only the Intune assignment is tested." }

                # 3. Reapply the current user, verify it, and always verify and restore afterwards
                [System.Collections.Generic.List[string]]$Errors    = [System.Collections.Generic.List[string]]::new()
                [bool]$IntuneAttempted                              = $false
                [bool]$StateAttempted                               = $false
                try {
                    $IntuneAttempted    = $true
                    $Results            = Invoke-MgGraphRequestBatch -GraphObjects @([PSCustomObject]@{ id = $DeviceId; body = @{ '@odata.id' = "$DiagGraphBaseUri/beta/users/$OriginalUserId" } }) `
                        -GraphObject 'deviceManagement/managedDevices' -GraphQuery '/users/$ref' -GraphMethod POST -GraphRunProfile beta -GraphTreatAlreadyExistsAsSuccess -Confirm:$false -GraphWaitTime $DiagGraphWaitTime -GraphMaxRetry $DiagGraphMaxRetry -GraphBaseUri $DiagGraphBaseUri
                    if (-not $Results -or -not $Results.ContainsKey($DeviceId) -or -not $Results[$DeviceId].Success) { throw 'Reapplying the current primary user failed or returned no successful result.' }
                    & $WaitForAssignment $OriginalUserId
                    if ($DiagUseDeviceState) {
                        $StateAttempted = $true
                        Set-AutomationVariable -Name $VariableName -Value $TemporaryJson -ErrorAction Stop
                        if ((Get-AutomationVariable -Name $VariableName -ErrorAction Stop) -cne $TemporaryJson) { throw 'The temporary DeviceState read-back did not match.' }
                    }
                }
                catch { $Errors.Add("Roundtrip: $($_.Exception.Message)") }
                finally {
                    # The test did not change the intended user, so never overwrite a concurrent manual assignment
                    if ($IntuneAttempted) {
                        try { & $WaitForAssignment $OriginalUserId }
                        catch { $Errors.Add("INTUNE VERIFICATION FAILED (device '$DeviceId', original user '$OriginalUserId', no reassignment attempted): $($_.Exception.Message)") }
                    }
                    if ($StateAttempted) {
                        try {
                            Set-AutomationVariable -Name $VariableName -Value $OriginalJson -ErrorAction Stop
                            if ((Get-AutomationVariable -Name $VariableName -ErrorAction Stop) -cne $OriginalJson) { throw 'The restored DeviceState read-back did not match.' }
                        }
                        catch { $Errors.Add("DEVICESTATE RESTORE FAILED ('$VariableName'): $($_.Exception.Message)") }
                    }
                }
                if ($Errors.Count -gt 0) { throw ($Errors -join ' | ') }
                [string]$Result                                     = if ($DiagUseDeviceState) { "TestSingleDevice passed: the primary user was reapplied and verified, and the original DeviceState was restored for device '$DeviceId'. Reassignment to a different user was not tested." } else { "TestSingleDevice passed: the primary user was reapplied and verified for device '$DeviceId'. DeviceState was not tested because it is unavailable, and reassignment to a different user was not tested." }
                [string]$StateTest = if ($DiagUseDeviceState) { 'restored' } else { 'not tested' }
                & $DiagAddReport -Target $Selected.deviceName -OldValue '' -NewValue '' -Action 'Correct-PrimaryUserTest' -Details "Primary user reapplied and verified. DeviceState: $StateTest. Different-user assignment not tested." -Scope Test -ReportDeviceId $Selected.id
                Write-Output $Result
                }
                catch {
                    & $DiagAddReport -Target $(if ($null -ne $Selected) { $Selected.deviceName } else { 'TestSingleDevice' }) -Action 'Failed-PrimaryUserTest' -Details "Primary user test failed. Error: $($_.Exception.Message)" -Scope Test -ReportDeviceId $(if ($null -ne $Selected) { $Selected.id } else { '' })
                    throw
                }
            }
            'ReadOnlyDrift' {
                [hashtable]$Counts  = @{ 'Correct-DeviceStateMatch' = 0; 'Warning-PrimaryUserDrift' = 0; 'Skipped-DeviceStateNoBaseline' = 0 }
                foreach ($Device in $DiagDevices) {
                    [string]$CurrentUserId  = [string]$Device.userId
                    $Record                 = $null
                    if ($Device.id) { [string]$StateId = ([string]$Device.id).ToLowerInvariant(); $Record = $DiagStore.Partitions[$StateId.Substring(0, 1)].devices[$StateId] }
                    [string]$Baseline       = if ($null -ne $Record) { $Record.baselineUserId } else { '' }
                    [string]$Locked = if ($null -ne $Record -and $Record.locked) { 'yes' } else { 'no' }
                    if (-not $Baseline) { $Action = 'Skipped-DeviceStateNoBaseline'; $Details = "Device has no saved primary user baseline. Drift not evaluated. Locked: $Locked." }
                    elseif ($Baseline -eq $CurrentUserId) { $Action = 'Correct-DeviceStateMatch'; $Details = "Primary user matches the DeviceState baseline. Locked: $Locked." }
                    else { $Action = 'Warning-PrimaryUserDrift'; $Details = "Primary user differs from DeviceState baseline. No changes made. Locked: $Locked." }
                    $Counts[$Action]++
                    & $DiagAddReport -Target $Device.deviceName -OldValue $Baseline -NewValue $CurrentUserId -Action $Action -Details $Details -ReportDeviceId $Device.id
                }
                Write-Output "ReadOnlyDrift: $($Counts['Correct-DeviceStateMatch']) match, $($Counts['Warning-PrimaryUserDrift']) drifted, $($Counts['Skipped-DeviceStateNoBaseline']) without a saved user."
            }
        }
    }

    End {
        # End function and report memory usage
        [double]$MemoryUsage    = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
        Write-Verbose "Function finished. Memory usage: $MemoryUsage MB"
    }
}
#endregion

#region ---------------------------------------------------[[Script Execution]------------------------------------------------------
# Run mode overview. Each mode follows applicable steps to its exit boundary, then runs final cleanup and reporting:
#   Run mode                                                Steps   What it does
#   FixCreateDeviceState                                    1-3     Creates missing variables, ARM authentication may be needed, no Graph sign-in
#   FixPurgeDeviceState                                     1-3     Creates missing variables and purges DeviceState, ARM authentication may be needed, no Graph sign-in
#   TestAccess                                              1-5     Checks Graph, configured clear groups, Log Analytics when enabled, and DeviceState access
#   FixCleanDeviceState, TestSingleDevice, ReadOnlyDrift    1-7     Cleans state, tests the current assignment, or reports drift, without a sign-in lookup
#   ProdInitial, ProdNew, ProdAll                           1-11    Assigns or removes primary users, saves DeviceState when available and writes are enabled
#   ReadOnlyProdInitial, ReadOnlyProdNew, ReadOnlyProdAll   1-11    Previews the corresponding Prod mode, no Intune or DeviceState writes, logs and reports may be written
#   TestAllRunModes                                         0       Runs each mode in $TestAllRunModesOrder, including production writes unless previewed, then summarizes and stops
# Each step logs its own error. The outer catch preserves it if final cleanup also fails.

# 0. TestAllRunModes (development only): FixCreateDeviceState may create missing variables; production modes perform real writes.
# Run each mode before any logging starts so each run has its own log, report and preferences.
if ($ScriptRunMode -eq 'TestAllRunModes') {
    [scriptblock]$ThisScript            = $MyInvocation.MyCommand.ScriptBlock                       # Works without a file path, as in Azure Automation
    [hashtable]$BaseRunParams           = @{}
    foreach ($Key in $PSBoundParameters.Keys) { $BaseRunParams[$Key] = $PSBoundParameters[$Key] }
    $TestAllResults                     = [System.Collections.Generic.List[object]]::new()
    foreach ($TestRunMode in $TestAllRunModesOrder) {
        [hashtable]$RunParams           = $BaseRunParams.Clone()
        $RunParams['ScriptRunMode']     = $TestRunMode
        if ($TestRunMode -in $TestAllRunModesToRunWhatIf) { $RunParams['WhatIf'] = $true }
        $RunParams['ErrorVariable']     = 'RunErrors'
        [bool]$RunWhatIf                = $RunParams.ContainsKey('WhatIf') -and [bool]$RunParams['WhatIf']
        Write-Output "==================== TestAllRunModes: $TestRunMode$(if ($RunWhatIf) { ' (WhatIf)' }) ===================="
        $RunErrors                      = @()
        [string]$RunStatus              = 'Passed'
        $RunTimer                       = [System.Diagnostics.Stopwatch]::StartNew()
        try { & $ThisScript @RunParams }
        catch { $RunStatus = "Failed: $($_.Exception.Message)" }
        $RunTimer.Stop()
        if ($RunStatus -eq 'Passed' -and @($RunErrors).Count -gt 0) { $RunStatus = "Failed: $(@($RunErrors).Count) non-terminating error(s)" }
        $TestAllResults.Add([PSCustomObject]@{ RunMode = $TestRunMode; WhatIf = $RunWhatIf; Seconds = [math]::Round($RunTimer.Elapsed.TotalSeconds, 1); Status = $RunStatus })
    }
    Write-Output "==================== TestAllRunModes summary ===================="
    Write-Output ($TestAllResults | Format-Table -AutoSize -Wrap | Out-String -Width 250).TrimEnd()
    $ErrorActionPreference      = $script:OriginalErrorActionPreference
    $VerbosePreference          = $script:OriginalVerbosePreference
    $WhatIfPreference           = $script:OriginalWhatIfPreference
    [int]$FailedRunCount        = @($TestAllResults | Where-Object { $_.Status -notlike 'Passed*' }).Count
    if ($FailedRunCount -gt 0) { throw "TestAllRunModes: $FailedRunCount of $($TestAllResults.Count) RunModes failed." }
    return
}

# Start T-Bone custom logging (can be removed if you don't want to use T-Bone logging)
Invoke-TboneLog -LogMode Start -Logname $LogName -LogToGUI $LogToGUI -LogToEventlog $LogToEventlog -LogEventIds $LogEventIds -LogToDisk $LogToDisk -LogPath $LogToDiskPath -LogToHost $LogToHost

[System.Management.Automation.ErrorRecord]$RunFailure = $null
try {
    # 1. Validate the name filters before anything is read or changed
    try {
        [regex]$DeviceIncludeFilter = ConvertTo-NameFilter  -NameFilterPatterns $DeviceFilterIncludeNames   -NameFilterParameterName    'DeviceFilterIncludeNames'
        [regex]$DeviceExcludeFilter = ConvertTo-NameFilter  -NameFilterPatterns $DeviceFilterExcludeNames   -NameFilterParameterName    'DeviceFilterExcludeNames'
        [regex]$GroupIncludeFilter  = ConvertTo-NameFilter  -NameFilterPatterns $DeviceFilterIncludeGroups  -NameFilterParameterName    'DeviceFilterIncludeGroups'
        [regex]$GroupExcludeFilter  = ConvertTo-NameFilter  -NameFilterPatterns $DeviceFilterExcludeGroups  -NameFilterParameterName    'DeviceFilterExcludeGroups'
        [regex]$UserIncludeFilter   = ConvertTo-NameFilter  -NameFilterPatterns $UserFilterIncludeUserNames -NameFilterParameterName    'UserFilterIncludeUserNames'
        [regex]$UserExcludeFilter   = ConvertTo-NameFilter  -NameFilterPatterns $UserFilterExcludeUserNames -NameFilterParameterName    'UserFilterExcludeUserNames'
        [regex]$KeepUserFilter      = ConvertTo-NameFilter  -NameFilterPatterns $DeviceFilterKeepUsers      -NameFilterParameterName    'DeviceFilterKeepUsers '
        Write-Verbose "Success to validate the name filters"
    }
    catch {
        & $AddReport -Target 'Configuration' -Action 'Failed-Configuration' -Details "Configuration invalid. Setting: name filters; error: $($_.Exception.Message)" -Scope Run
        Write-Error "Failed to validate the name filters: $($_.Exception.Message)"
        throw
    }

    # 2. Load DeviceState before any sign-in, so a bad DeviceState fails early. ProdInitial purges it first, so the run rebuilds it from empty. ReadOnlyDrift requires DeviceState.
    try {
        if ($ScriptRunMode -eq 'ProdInitial') {
            # The purge is only logged, not reported per variable
            [scriptblock]$PurgeReport   = { param($Target, $OldValue, $NewValue, $Action, $Details) Write-Verbose "DeviceState purge of ${Target} (${OldValue}): $Action. $Details" }
            [PSCustomObject]$Purge      = Invoke-DeviceState -DeviceStateAction Purge -DeviceStateAddReport $PurgeReport -DeviceStateAllowAbsent -DeviceStateVariablePrefix $DeviceStateVariablePrefix
            if ($Purge.Failed -gt 0) { throw "DeviceState could not be purged ($($Purge.Failed) of 16 variables failed), so ProdInitial stops. Run FixPurgeDeviceState to find and fix the cause." }
        }
        if ($ScriptRunMode -eq 'ReadOnlyDrift') { $DeviceStateStore = Invoke-DeviceState -DeviceStateAction Read -DeviceStateVariablePrefix $DeviceStateVariablePrefix } elseif ($UseDeviceState -and $EffectiveRunMode -in 'ProdInitial', 'ProdNew', 'ProdAll', 'TestSingleDevice', 'TestAccess', 'FixCleanDeviceState') { $DeviceStateStore = Invoke-DeviceState -DeviceStateAction Read -DeviceStateAllowAbsent -DeviceStateVariablePrefix $DeviceStateVariablePrefix }
        # Without DeviceState the Prod modes run without it and save nothing. TestAccess and FixCleanDeviceState report the absence themselves
        if ($UseDeviceState -and $null -eq $DeviceStateStore -and $ScriptRunMode -notin 'FixCreateDeviceState', 'FixPurgeDeviceState', 'TestAccess', 'FixCleanDeviceState') {
            $UseDeviceState     = $false
            $PersistDeviceState = $false
            & $AddReport -Target 'DeviceState' -Action 'Warning-DeviceStateUnavailable' -Details 'DeviceState unavailable. Processing continues without saved results or manual-change protection.' -Scope Run
        }
        if ($ScriptRunMode -like 'ReadOnlyProd*') { Write-Output "${ScriptRunMode}: previewing $EffectiveRunMode. Intune and DeviceState writes are disabled." }
        if ($ScriptRunMode -eq 'ReadOnlyProdInitial') { Write-Output 'ProdInitial purges DeviceState first, so every device is evaluated and the saved DeviceState is not used.' }
        Write-Verbose "Success to load DeviceState. ScriptRunMode=$ScriptRunMode, effective mode=$EffectiveRunMode, DeviceState enabled=$UseDeviceState, DeviceState writes=$PersistDeviceState"
    }
    catch {
        & $AddReport -Target 'DeviceState' -Action 'Failed-DeviceStateRead' -Details "DeviceState could not be loaded. Error: $($_.Exception.Message)" -Scope Run
        Write-Error "Failed to load DeviceState: $($_.Exception.Message)"
        throw
    }

    # 3. FixCreateDeviceState needs no sign-in or devices, and must not depend on a readable DeviceState.
    if ($ScriptRunMode -eq 'FixCreateDeviceState') {
        try {
            [PSCustomObject]$CreateResult = Invoke-DeviceState -DeviceStateAction Create -DeviceStateAddReport $AddReport -DeviceStateAuthParams $SharedAuthParams -DeviceStateEnvironment $AuthEnvironment -DeviceStateUseDeviceCode $AuthUseDeviceCode -DeviceStateArmBaseUri $ArmBaseUri -DeviceStateVariablePrefix $DeviceStateVariablePrefix @AutomationAccountParams
            if ($CreateResult.Failed -gt 0) { throw "Failed to create $($CreateResult.Failed) of $($CreateResult.Missing) missing DeviceState variables." }
            Write-Verbose "Created $($CreateResult.Created) of $($CreateResult.Missing) missing DeviceState variables"
            Write-Verbose "Success to run $ScriptRunMode"
        }
        catch {
            & $AddReport -Target 'DeviceState' -Action 'Failed-DeviceStateCreate' -Details "DeviceState variable creation failed. Error: $($_.Exception.Message)" -Scope Run
            Write-Error "Failed to run ${ScriptRunMode}: $($_.Exception.Message)"
            throw
        }
        return
    }

    # FixPurgeDeviceState needs no sign-in or devices, and must not depend on a readable DeviceState. It first creates the missing variables, so the purge can reset all 16. A failed create or purge just reports as fail
    if ($ScriptRunMode -eq 'FixPurgeDeviceState') {
        try {
            $null   = Invoke-DeviceState -DeviceStateAction Create -DeviceStateAddReport $AddReport -DeviceStateAuthParams $SharedAuthParams -DeviceStateEnvironment $AuthEnvironment -DeviceStateUseDeviceCode $AuthUseDeviceCode -DeviceStateArmBaseUri $ArmBaseUri -DeviceStateVariablePrefix $DeviceStateVariablePrefix @AutomationAccountParams
            Write-Verbose "Success to create the missing DeviceState variables"
        }
        catch {
            & $AddReport -Target 'DeviceState' -Action 'Failed-DeviceStateCreate' -Details "DeviceState variable creation failed. Error: $($_.Exception.Message)" -Scope Run
            Write-Warning "Failed to create the missing DeviceState variables, so the purge resets only the existing ones: $($_.Exception.Message)"
        }
        try {
            $null   = Invoke-DeviceState -DeviceStateAction Purge -DeviceStateAddReport $AddReport -DeviceStateVariablePrefix $DeviceStateVariablePrefix
            Write-Verbose "Success to run $ScriptRunMode"
        }
        catch {
            & $AddReport -Target 'DeviceState' -Action 'Failed-DeviceStatePurge' -Details "DeviceState reset failed. Error: $($_.Exception.Message)" -Scope Run
            Write-Error "Failed to run ${ScriptRunMode}: $($_.Exception.Message)"
            throw
        }
        # Early exit: the purge is finished
        return
    }

    # 4. Sign in to Graph with the shared sign-in parameters, which are reused for the Log Analytics token
    try {
        Invoke-ConnectMgGraph @SharedAuthParams -AuthRequiredScopes $AuthRequiredScopes
        Write-Verbose "Success to get Access Token to Graph"
    }
    catch {
        & $AddReport -Target 'Microsoft Graph' -Action 'Failed-Authentication' -Details "Microsoft Graph authentication failed. Error: $($_.Exception.Message)" -Scope Run
        # Only the real connect reproduces the Azure.Core/Azure.Identity assembly-set mismatch
        if ($_.Exception.Message -match 'Azure\.(Identity|Core)' -and $_.Exception.Message -match 'Method not found|MissingMethod|Could not load|assembly') {
            Write-Error "Microsoft Graph sign-in failed due to an Azure.Identity/Azure.Core assembly conflict. This script does not load Az, so another module (typically Az.Accounts) was loaded in this PowerShell session before the script ran. Run the script in a new session without that module (for example 'pwsh -NoProfile -File <script>'). Original error: $($_.Exception.Message)"
            throw "Azure.Identity assembly conflict with a module loaded earlier in this session, see the message above."
        }
        Write-Error "Failed to get Access Token to Graph: $($_.Exception.Message)"
        throw
    }

    # 5. TestAccess checks access only and needs no devices
    if ($ScriptRunMode -eq 'TestAccess') {
        try {
            [hashtable]$TestAccessParams    = @{
                DiagAuthParams                  = $SharedAuthParams
                DiagAuthEnvironment             = $AuthEnvironment
                DiagAuthUseDeviceCode           = $AuthUseDeviceCode
                DiagLogAnalyticsTables          = @($LogAnalyticsInteractiveTable, $LogAnalyticsNonInteractiveTable)
                DiagLogAnalyticsUseSearchApi    = $LogAnalyticsUseSearchApi
                DiagLogAnalyticsTimeoutSec      = $LogAnalyticsTimeoutSec
                DiagClearPrimaryUserGroups      = $DeviceFilterClearUserGroups
                DiagEndTime                     = $SignInsEndTime
            }
            Invoke-PrimaryUserDiagnostics -DiagRunMode TestAccess -DiagAddReport $AddReport -DiagStore $DeviceStateStore @TestAccessParams @LogAnalyticsWorkspaceParams -DiagGraphMaxRetry $GraphRequestParams.GraphMaxRetry -DiagGraphWaitTime $GraphRequestParams.GraphWaitTime -DiagGraphBaseUri $GraphRequestParams.GraphBaseUri
            Write-Verbose "Success to run $ScriptRunMode"
        }
        catch {
            Write-Error "Failed to run ${ScriptRunMode}: $($_.Exception.Message)"
            throw
        }
        # Early exit: the access test is finished
        return
    }

    # 6. Get the managed devices in scope. FixCleanDeviceState needs every Intune device, so it uses no scope, activity, management or name filter.
    try {
        if ($ScriptRunMode -eq 'FixCleanDeviceState') { [hashtable]$DeviceScopeParams   = @{ DeviceFilterOS = @('All'); DeviceFilterTimespan = 0; DeviceFilterIntuneOnly = $false } }
        else {
            [string[]]$ClearGroups          = if ($EffectiveRunMode -in 'ProdInitial', 'ProdNew', 'ProdAll') { $DeviceFilterClearUserGroups } else { @() }
            [hashtable]$DeviceScopeParams   = @{
                DeviceFilterOS              = $DeviceFilterOS
                DeviceFilterTimespan        = $DeviceFilterTimespan
                DeviceFilterIntuneOnly      = $DeviceFilterIntuneOnly
                DeviceFilterIncludeNames    = $DeviceIncludeFilter
                DeviceFilterExcludeNames    = $DeviceExcludeFilter
                DeviceFilterIncludeGroups   = $GroupIncludeFilter
                DeviceFilterExcludeGroups   = $GroupExcludeFilter
                DeviceFilterClearUserGroups = $ClearGroups
            }
        }
        # Only the modes that evaluate primary users report the devices the name and group filters leave out
        if ($ScriptRunMode -like 'Prod*' -or $ScriptRunMode -like 'ReadOnlyProd*') {
            $DeviceScopeParams['DeviceFilterAddReport'] = $AddReport
            $DeviceScopeParams['DeviceFilterTrackDevice'] = {
                param($Device, $CurrentUpn)
                $PendingReportDevices[[string]$Device.id] = [PSCustomObject]@{ id = [string]$Device.id; deviceName = [string]$Device.deviceName; userPrincipalName = [string]$CurrentUpn }
            }
        }
        $AllDevices = Get-ManagedDevicesInScope @DeviceScopeParams -DeviceFilterGraphMaxRetry $AnalyticsAndGraphMaxRetry -DeviceFilterGraphWaitTime $AnalyticsAndGraphWaitTime -DeviceFilterGraphBaseURL $GraphBaseUri
        Write-Verbose "Success to get $($AllDevices.Count) managed devices in scope"
    }
    catch {
        & $AddReport -Target 'Device inventory' -Action 'Failed-DeviceRetrieval' -Details "Device retrieval failed. Inventory may be incomplete. Error: $($_.Exception.Message)" -Scope Run
        Write-Error "Failed to get the managed devices in scope: $($_.Exception.Message)"
        throw
    }

    # 7. FixCleanDeviceState, TestSingleDevice and ReadOnlyDrift work on the devices in scope and need no sign-in lookup
    if ($ScriptRunMode -in 'FixCleanDeviceState', 'TestSingleDevice', 'ReadOnlyDrift') {
        try {
            if ($ScriptRunMode -eq 'FixCleanDeviceState') {
                if ($null -eq $DeviceStateStore) { throw "There is no DeviceState to clean: the Automation variable commands are unavailable or all 16 $DeviceStateVariablePrefix* variables are absent." }
                Invoke-DeviceState -DeviceStateAction Clean -DeviceStateStore $DeviceStateStore -DeviceStateDevices $AllDevices -DeviceStateAddReport $AddReport
            }
            else { Invoke-PrimaryUserDiagnostics -DiagRunMode $ScriptRunMode -DiagDevices $AllDevices -DiagStore $DeviceStateStore -DiagAddReport $AddReport -DiagKeepUserFilter $KeepUserFilter -DiagUseDeviceState $UseDeviceState -DiagGraphMaxRetry $GraphRequestParams.GraphMaxRetry -DiagGraphWaitTime $GraphRequestParams.GraphWaitTime -DiagGraphBaseUri $GraphRequestParams.GraphBaseUri }
            Write-Verbose "Success to run $ScriptRunMode"
        }
        catch {
            if ($ScriptRunMode -eq 'FixCleanDeviceState') { & $AddReport -Target 'DeviceState' -Action 'Failed-DeviceStateClean' -Details "DeviceState cleanup failed. Error: $($_.Exception.Message)" -Scope Run }
            Write-Error "Failed to run ${ScriptRunMode}: $($_.Exception.Message)"
            throw
        }
        # Early exit: the fix or diagnostic run mode is finished
        return
    }

    # 8. Select the devices for the sign-in lookup. The others keep their primary user and are reported with the reason
    try {
        [PSCustomObject]$Selection  = Select-DevicesToProcess -DevicesToProcessDevices $AllDevices -DevicesToProcessRunMode $EffectiveRunMode -DevicesToProcessStore $DeviceStateStore -DevicesToProcessKeepUserFilter $KeepUserFilter -DevicesToProcessGracePeriod $DevicesToProcessGracePeriod -DevicesToProcessLockManual $DevicesToProcessLockManual -DevicesToProcessAddReport $AddReport
        Write-Verbose "Success to select $($Selection.Devices.Count) devices for the sign-in lookup and $($Selection.ClearDevices.Count) devices to clear"
    }
    catch {
        & $AddReport -Target 'Device selection' -Action 'Failed-DeviceSelection' -Details "Device selection failed. Error: $($_.Exception.Message)" -Scope Run
        Write-Error "Failed to select the devices to reconcile: $($_.Exception.Message)"
        throw
    }

    # 9. Connect to Log Analytics when a workspace ID is set and there are devices to look up. A failed connection does not stop the run: Microsoft Graph then serves the whole sign-in lookup
    [PSCustomObject]$LogAnalyticsConnection = $null
    if (-not [string]::IsNullOrWhiteSpace($LogAnalyticsWorkspaceId) -and $Selection.Devices.Count -gt 0) {
        try {
            $LogAnalyticsConnection = Get-LogAnalyticsConnection -LogAnalyticsConAuthParams $SharedAuthParams -LogAnalyticsConAuthEnv $AuthEnvironment -LogAnalyticsConUseDeviceCode $AuthUseDeviceCode -LogAnalyticsConWorkspaceID $LogAnalyticsWorkspaceId
            Write-Verbose "Success to connect to Log Analytics workspace $($LogAnalyticsConnection.WorkspaceId)"
        }
        catch {
            & $AddReport -Target 'Log Analytics' -Action 'Warning-SignInSourceFallback' -Details 'Preferred sign-in source unavailable or empty. Using Microsoft Graph. Rule: all.' -Scope Run
            Write-Warning "Failed to connect to Log Analytics, the sign-ins are retrieved from Microsoft Graph instead: $($_.Exception.Message)"
        }
    }

    # 10. Find the selected sign-in user of each device. Log Analytics and Graph sign-ins are processed the same way
    try {
        [System.Collections.Generic.Dictionary[string, object]]$Candidates  = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
        if ($Selection.Devices.Count -eq 0) { Write-Output 'No devices need a sign-in lookup.' }
        else {
            [System.Collections.Generic.List[string]]$SummaryLines  = [System.Collections.Generic.List[string]]::new()
            [hashtable]$CandidateParams                             = @{
                UserCandidateDevices                            = $Selection.Devices
                UserCandidateOperatingSystems                   = $DeviceFilterOS
                UserCandidateAppIds                             = $AppIdByOsHash
                UserCandidateStartTime                          = $SignInsStartTime
                UserCandidateEndTime                            = $SignInsEndTime
                UserCandidateSelection                          = $UserCandidateSelection
                UserCandidateOutcomes                           = $CandidateOutcomes
                UserCandidateAddReport                          = $AddReport
                UserCandidateIncludeUserFilter                  = $UserIncludeFilter
                UserCandidateExcludeUserFilter                  = $UserExcludeFilter
                UserCandidateMinSignInCount                     = $UserCandidateMinSignInCount
                UserCandidateSignInThreshold                    = $UserCandidateSignInThreshold
                UserCandidateSummaryLines                       = $SummaryLines
                UserCandidateGraphChunkDays                     = $GraphChunkDays
                UserCandidateGraphMaxRetry                      = $GraphRequestParams.GraphMaxRetry
                UserCandidateGraphWaitTime                      = $GraphRequestParams.GraphWaitTime
                UserCandidateGraphBaseUri                       = $GraphRequestParams.GraphBaseUri
                UserCandidateLogAnalyticsConnection             = $LogAnalyticsConnection
                UserCandidateLogAnalyticsSignInKql              = $LogAnalyticsSignInKql
                UserCandidateLogAnalyticsInteractiveTable       = $LogAnalyticsInteractiveTable
                UserCandidateLogAnalyticsNonInteractiveTable    = $LogAnalyticsNonInteractiveTable
                UserCandidateLogAnalyticsChunkDays              = $LogAnalyticsChunkDays
                UserCandidateLogAnalyticsTimeoutSec             = $LogAnalyticsTimeoutSec
                UserCandidateLogAnalyticsMaxRetry               = $AnalyticsAndGraphMaxRetry
                UserCandidateLogAnalyticsWaitTime               = $AnalyticsAndGraphWaitTime
                UserCandidateLogAnalyticsUseSearchApi           = $LogAnalyticsUseSearchApi
            }
            $Candidates                                             = Get-PrimaryUserCandidates @CandidateParams
            if ($LogAnalyticsShowSummary) { foreach ($SummaryLine in $SummaryLines) { Write-Output $SummaryLine } }
        }
        Write-Verbose "Success to get $($Candidates.Count) primary user candidates"
    }
    catch {
        Write-Error "Failed to get the primary user candidates: $($_.Exception.Message)"
        throw
    }

    # 11. Compare with the current primary users, then apply the changes (the ReadOnlyProd modes only preview them)
    try {
        Set-PrimaryUsers -SetUserDevices $Selection.Devices -SetUserClearDevices $Selection.ClearDevices -SetUserCandidates $Candidates -SetUserCandidateSelection $UserCandidateSelection -SetUserCandidateOutcomes $CandidateOutcomes -SetUserStore $DeviceStateStore -SetUserAddReport $AddReport -SetUserPreviewOnly:($ScriptRunMode -like 'ReadOnlyProd*') -SetUserGraphWaitTime $GraphRequestParams.GraphWaitTime -SetUserGraphMaxRetry $PrimaryUserGraphMaxRetry -SetUserGraphBatchIntervalMilliseconds $PrimaryUserGraphBatchIntervalMilliseconds -SetUserGraphBaseUri $GraphRequestParams.GraphBaseUri
        Write-Verbose "Success to compare and update the primary users"
    }
    catch {
        Write-Error "Failed to compare or update the primary users: $($_.Exception.Message)"
        throw
    }
}
catch {
    $RunFailure = $_
    throw
}
finally {
    [System.Collections.Generic.List[string]]$FinalizationErrors = [System.Collections.Generic.List[string]]::new()
    try {
        foreach ($Device in @($PendingReportDevices.Values)) {
            $Outcome = $CandidateOutcomes[[string]$Device.id]
            [string]$Action = if ($null -ne $RunFailure) { 'Failed-ReconciliationIncomplete' } else { 'Failed-DeviceResultMissing' }
            [string]$Details = if ($null -ne $RunFailure) { "Evaluation interrupted. Assignment status not confirmed; a write may have been submitted. Error: $($RunFailure.Exception.Message)" } else { 'Device has no final evaluation result. Assignment status not confirmed.' }
            if ($null -ne $Outcome -and $Outcome.Action -eq 'Failed-SignInLookup') { $Action = $Outcome.Action; $Details = $Outcome.Details }
            & $AddReport -Target $Device.deviceName -OldValue $Device.userPrincipalName -NewValue 'N/A' -Action $Action -Details $Details -ReportDeviceId $Device.id
        }
        # 1. Save state before releasing data or stopping the logger. Never retry a previously failed checkpoint.
        if ($PersistDeviceState -and $null -ne $DeviceStateStore) {
            try {if ($DeviceStateStore.Failure) { throw $DeviceStateStore.Failure } Invoke-DeviceState -DeviceStateAction Save -DeviceStateStore $DeviceStateStore -ErrorAction Stop}
            catch {
                & $AddReport -Target 'DeviceState' -Action 'Failed-DeviceStateSave' -Details "DeviceState checkpoint failed. Device changes may already exist. Error: $($_.Exception.Message)" -Scope Run
                $FinalizationErrors.Add("DeviceState checkpoint failed: $($_.Exception.Message)")
                Microsoft.PowerShell.Utility\Write-Warning $FinalizationErrors[$FinalizationErrors.Count - 1] -WarningAction Continue
            }
        }
        # 2. Release working data, but keep report entries until reporting is finished.
        [int]$UpdatedCount = if ($ReportResults.ContainsKey('Success-PrimaryUserSet')) { $ReportResults['Success-PrimaryUserSet'].Count } else { 0 }
        [int]$FailedCount = 0
        foreach ($ReportAction in $ReportResults.Keys) {
            if ($ReportAction -eq 'Failed' -or $ReportAction -like 'Failed-*') { $FailedCount += $ReportResults[$ReportAction].Count }
        }
        Write-Verbose "Summary: Updated=$UpdatedCount, Failed=$FailedCount"
        Remove-Variable -Name AllDevices, Selection, Candidates, DeviceStateStore, LogAnalyticsConnection, CandidateParams -ErrorAction Ignore -WhatIf:$false
        # 3. Stop logging before reporting, so reports use the original Write-* cmdlets.
        try { Invoke-TboneLog -LogMode Stop -ErrorAction Stop }
        catch {
            & $AddReport -Target 'Logging' -Action 'Failed-LogFinalization' -Details "Log finalization failed. Error: $($_.Exception.Message)" -Scope Run
            $FinalizationErrors.Add("Log finalization failed: $($_.Exception.Message)")
            Microsoft.PowerShell.Utility\Write-Warning $FinalizationErrors[$FinalizationErrors.Count - 1] -WarningAction Continue
        }
        # 4. Attempt reporting even if saving state or stopping logging failed.
        try {
            if ($ReportEnabled) { Invoke-ScriptReport -ReportTitle $ReportTitle -ReportResults $ReportResults -ReportStartTime $ReportStartTime -ReportDetailed $ReportDetailed -ReportToDisk $ReportToDisk -ReportToDiskPath $ReportToDiskPath -ReportFormat $ReportFormat -ErrorAction Stop }
            else { Write-Verbose "Report generation not requested" }
        }
        catch {
            [bool]$IsReportExportFailure = [bool]$_.Exception.Data['ReportExportFailed']
            [string]$ReportFailureAction = if ($IsReportExportFailure) { 'Failed-ReportExport' } else { 'Failed-ReportGeneration' }
            [string]$ReportFailureDetails = if ($IsReportExportFailure) { "Report export failed. Format: $ReportFormat; error: $($_.Exception.Message)" } else { "Report generation failed. Error: $($_.Exception.Message)" }
            & $AddReport -Target 'Report' -Action $ReportFailureAction -Details $ReportFailureDetails -Scope Run
            $FinalizationErrors.Add("Report generation failed: $($_.Exception.Message)")
            Microsoft.PowerShell.Utility\Write-Warning $FinalizationErrors[$FinalizationErrors.Count - 1] -WarningAction Continue
            try { Invoke-ScriptReport -ReportTitle $ReportTitle -ReportResults $ReportResults -ReportStartTime $ReportStartTime -ReportDetailed $false -ReportToDisk $false -ErrorAction Stop }
            catch { Microsoft.PowerShell.Utility\Write-Warning "Failed to display the final report summary: $($_.Exception.Message)" -WarningAction Continue }
        }
    }
    finally {
        $ReportResults.Clear()
        $PendingReportDevices.Clear()
        $CandidateOutcomes.Clear()
        # Restore preferences even when finalization fails; leave Graph connected for reuse.
        $ErrorActionPreference = $script:OriginalErrorActionPreference
        $VerbosePreference     = $script:OriginalVerbosePreference
        $WhatIfPreference      = $script:OriginalWhatIfPreference
    }
    [double]$MemoryUsage = [Math]::Round(([System.GC]::GetTotalMemory($false) / 1MB), 2)
    Microsoft.PowerShell.Utility\Write-Verbose "Script finished. Memory usage: $MemoryUsage MB"
    if ($FinalizationErrors.Count -gt 0 -and $null -eq $RunFailure) { throw ($FinalizationErrors -join [Environment]::NewLine) }
}
#endregion