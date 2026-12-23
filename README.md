# Collection of Mr T-Bone´s Intune scripts

## [Set-IntunePrimaryUsers.ps1](<Set-IntunePrimaryUsers.ps1>)
Script for Intune to set Primary User on Device

### Description
This script gets Entra Sign-in logs for Windows and application sign-ins,
determines the most frequent user in the last 30 days, and sets them as Primary User.
Uses Microsoft Graph and requires only the Microsoft.Graph.Authentication module.
## [Add-IntuneDeviceToGroupBasedOnPrimaryUser.ps1](<Add-IntuneDeviceToGroupBasedOnPrimaryUser.ps1>)
Script for Intune to add device to a group based on primary user

### Description
This script will get the All devices in Intune and their primary users.
The script then use a given attribute from the primary user (like Country, City) to add the device to a group based on that value
The script uses Ms Graph and only requires the Microsoft.Graph.Authentication module
## [Add-IntuneScopeTagsBasedOnPrimaryUser.ps1](<Add-IntuneScopeTagsBasedOnPrimaryUser.ps1>)
Script for Intune to set Scope Tags on Device based on Primary Users and their attributes

### Description
This script will get all devices and their current primary user and current scope tags
Get all users and the significant attribute for scope tagging
It will then set scope tags based on that attribute
The script uses Ms Graph and only requires the Microsoft.Graph.Authentication module
## [Set-EntraManagedIdentityPermissions.ps1](Set-EntraManagedIdentityPermissions.ps1)
Script for Entra/Azure to add required Microsoft Graph API permissions to a Managed Identity

### Description
This script connects to Entra ID with the Microsoft Graph module
Then assign the listed Microsoft Graph API permissions to the specified Managed Identity.

## [Test-AutomationVariableState.ps1](Test-AutomationVariableState.ps1)
Small cloud-runbook test for persistent device state using Automation variables.

Run inside the target Automation account with its system-assigned managed identity.
Add `Az.Accounts` and `Az.Automation` to the runtime environment and supply
`SubscriptionId`, `ResourceGroupName`, and `AutomationAccountName` as runbook parameters.
The identity needs `Microsoft.Automation/automationAccounts/variables/read` and
`Microsoft.Automation/automationAccounts/variables/write` at the account scope;
Automation Contributor is a broader built-in role option. Graph permissions do not grant these Azure permissions.

The test creates a unique encrypted variable, verifies its metadata, reads its JSON value,
updates synthetic device state using the internal runbook commands, and verifies the saved value.
It leaves the test variable for inspection; delete it manually afterward.
It tests creation/read/write, not deletion, cross-job persistence, or concurrency safety.
The target account must be the account executing the runbook.

## [Set-IntunePrimaryUsers.LAW2.ps1](Set-IntunePrimaryUsers.LAW2.ps1)
The Log Analytics primary-user variant uses one `RunMode` parameter to control reconciliation,
DeviceState access and preview behavior. **DeviceState** is the saved device data: 16 encrypted Automation
variables, `PrimaryUserState_0` to `PrimaryUserState_f` (see *Device state* below). It is optional; without it the
Prod modes still work, they just remember nothing between jobs and save nothing. A device is **Processed** once its
first confirmed update or already-correct evaluation is saved in DeviceState.

Internal reconciliation helpers validate OS/cloud names, effective run modes, retry settings,
query thresholds and grace-period lengths before processing. Limits match the script and downstream
helpers (Graph reads require 1-10 retries; batch writes allow 0-10). Sign-in chunks must be 1-90 days;
reversed time ranges throw and equal start/end times produce no chunks. Empty device/candidate
collections, an absent optional DeviceState and an empty primary-user ID remain supported where intended.

All modes respect the enrollment grace period (`EnrollmentGracePeriodDays`).

| RunMode | Purpose | Writes to Intune | Writes to DeviceState |
| --- | --- | --- | --- |
| `ReadOnlyProdInitial` | WhatIf result of `ProdInitial`: every device is evaluated and the saved DeviceState is not used | No | No |
| `ReadOnlyProdNew` (default) | WhatIf result of `ProdNew`; uses DeviceState when it is available | No | No |
| `ReadOnlyProdAll` | WhatIf result of `ProdAll`, including the manual changes it would lock or correct and the primary users it would clear | No | No |
| `ReadOnlyDrift` | List devices whose current primary user differs from DeviceState (and records locked by `ProtectManualChanges`); requires DeviceState | No | No |
| `TestAccess` | Check read access to Microsoft Graph, the clear group and Log Analytics, and add, modify and delete a test record in DeviceState, then restore it | No | Temporary test record |
| `TestSingleDevice` | Automatically select one filtered Windows device; reapply and verify its current primary user, and test DeviceState storage when available | Same-user request | Temporary when available |
| `FixPurgeDeviceState` | Delete all records in DeviceState to troubleshoot errors | No | Resets it to empty |
| `FixCleanDeviceState` | Remove records of devices that no longer exist in Intune, to keep DeviceState small and fast; requires DeviceState | No | Removes stale records |
| `ProdInitial` | Start over: purge DeviceState (if available), process all devices except filtered, save DeviceState (if available) | Needed primary-user changes | Rebuilds it when available |
| `ProdNew` | New devices: skip devices already Processed in DeviceState, process the rest except filtered, save DeviceState (if available) | Needed primary-user changes | When available |
| `ProdAll` | All devices: keep DeviceState, process all devices except filtered including Processed ones, lock manual changes (or correct them when `-ProtectManualChanges $false`), clear the primary user of devices in `ClearPrimaryUserGroupId`, save DeviceState (if available) | Needed primary-user changes and clearing | When available |

**Breaking change (3.0.0):** the run modes of 2.x are renamed, see the migration table below. `RunMode` defaults to
`ReadOnlyProdNew`, which enables WhatIf regardless of `-WhatIf:$false`, as do `ReadOnlyProdInitial` and
`ReadOnlyProdAll`. All other modes retain the built-in `-WhatIf` write safeguard. The ReadOnly modes do not write
DeviceState, including saved timestamps and locks.

Two parameters add the customer's logic requirements:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `EnrollmentGracePeriodDays` | `0` (off; the customer setting is `3`) | A newly enrolled device keeps its assigned primary user until the grace period, counted from the Intune enrollment date, has elapsed. |
| `ProtectManualChanges` | `$true` | `ProdAll` only. A primary user that was changed manually after the script set it is kept, and the DeviceState record is locked so the script never changes it back. `$false` corrects the manual change instead. |
| `ClearPrimaryUserGroupId` | empty (off) | Object ID (GUID) or exact display name of a group of devices that must never have a primary user. No Prod mode assigns a user to them; only `ProdAll` removes an existing primary user. |

- **ProdNew** is the scheduled mode. It uses DeviceState when it is available, skips every device that is already
  *Processed* in it (a device is Processed once its first confirmed update or already-correct evaluation is
  saved, even if someone later changes the primary user), processes the rest, and saves the outcome. Failed updates,
  no-log results, protected-account skips and grace-period skips do not make a device Processed, so they are tried
  again on the next run. **Without DeviceState there is nothing to skip, so every device is processed.** It can be
  scheduled repeatedly to pick up new enrollments, and it does not touch a manual change made to a Processed device
  (use `ReadOnlyDrift` to find those, then `ProdAll` to lock or correct them, or `ProdInitial` to rebuild everything).
- **ProdAll** reevaluates the whole fleet and keeps DeviceState. It processes every device except the filtered ones,
  **including devices already Processed**, and saves the outcome. A Graph update is sent only when a device's primary
  user differs from its most frequent sign-in user. Unlike `ProdInitial` it does **not** purge DeviceState, so
  unrelated records and `firstSeenUtc` values are kept; unlike `ProdNew` it does not skip Processed devices. It is
  slower than `ProdNew`, since it looks up sign-ins for the whole fleet, so schedule it less often (for example
  weekly) next to `ProdNew`. A malformed or partial DeviceState fails the run before any sign-in; run
  `FixPurgeDeviceState` to fix it. Without DeviceState it behaves like `ProdInitial`, and there is nothing to lock.
  - **Manual changes (`ProtectManualChanges`, default `$true`):** the script remembers the user it last set or
    confirmed on each device. When a device's primary user differs from that user, someone changed it manually: the
    device is reported `Skipped-ManualChange`, its DeviceState record is **locked**, and the script never changes it
    back. The lock is permanent: it stays even if the primary user later matches again, and is only removed by a
    purge (`ProdInitial`, `FixPurgeDeviceState`) or by deleting the record (`FixCleanDeviceState` for a device that
    is gone). A device without a record, or without a remembered user, is never treated as manually changed. With
    `-ProtectManualChanges $false`, `ProdAll` corrects the manual change like any other difference and clears the lock.
    `ReadOnlyProdAll` shows which devices would be locked.
  - **Clear group (`ClearPrimaryUserGroupId`):** devices that are members of this group (transitive device members)
    never get a primary user from the script. `ProdAll` removes the primary user they have (reported
    `Success-Cleared`, or `Correct` when there is none); `ProdNew` and `ProdInitial` only skip them
    (`Skipped-SharedDevice`) and leave an existing primary user alone. The group is given as an object ID (GUID) or an
    exact display name; an unknown or ambiguous name stops the run before anything is changed, so a typo never
    silently turns the feature off. The grace period still applies, and a locked record does not prevent the removal.
    No DeviceState record is written for these devices. Removing a primary user needs the same
    `DeviceManagementManagedDevices.ReadWrite.All` permission as assigning one.
- **ProdInitial** is the reset: it purges DeviceState first (when it is available), then processes every device
  except the filtered ones and saves the result as the new DeviceState. Use it for the first run, or to reevaluate the
  whole fleet. It stops before any sign-in when DeviceState cannot be purged (run `FixPurgeDeviceState` to find the
  cause). Without DeviceState it just processes every device. The purge is logged in verbose output, not as one
  report line per variable.
- All three Prod modes check for a valid DeviceState before processing. If all 16 variables are confirmed absent, or
  the Automation variable command is unavailable, they continue without it; otherwise they use it to persist
  Processed and saved-user information. A partial, malformed, inaccessible or invalid DeviceState remains an error and
  never triggers a fallback. Without DeviceState, nothing is remembered between jobs.
- All fleet modes respect existing OS/activity/name/group/protected-account filters as applicable.
- **Enrollment grace period (`EnrollmentGracePeriodDays`, default `0` = off; the customer setting is `3`):** a newly enrolled device keeps
  its assigned primary user, regardless of sign-in activity, until the grace period has elapsed. The clock starts at
  the Intune `enrolledDateTime`. If that is unavailable, the script uses `firstSeenUtc`, saved once per device in the
  DeviceState record and never refreshed (legacy records fall back to `evaluatedUtc`). Without an enrollment date and
  without DeviceState, the user is preserved because the grace period cannot be tracked. Protected devices are reported as
  `Skipped-GracePeriod`, are not marked Processed (so `ProdNew` still processes them afterwards) and skip the sign-in
  lookup. They become eligible on the first scheduled run after the grace period ends. The ReadOnly modes apply the same
  decision but never write `firstSeenUtc`. Applies to every Prod mode and the ReadOnlyProd previews, including the
  clear group removal.
- **ReadOnlyProdInitial**, **ReadOnlyProdNew** and **ReadOnlyProdAll** show what the matching Prod mode would do and
  never write anything.
  `ReadOnlyProdInitial` evaluates every device and does not read the saved DeviceState, because `ProdInitial` purges it
  first. `ReadOnlyProdNew` and `ReadOnlyProdAll` use DeviceState when all 16 variables are present and valid, so they also show which
  devices would be skipped as Processed or locked. If the Automation read command is unavailable, or all 16 variables
  are confirmed missing, they warn and preview without DeviceState. Available commands are used to probe each
  variable; null/empty values are invalid state, not evidence that a variable is missing. Missing-variable
  detection uses structured not-found errors, not message-text matching. Unrecognized errors fail conservatively.
  Partial state, malformed JSON, access-denied and service errors fail before Graph authentication rather than
  downgrading. Read checks do not prove write permissions; use `TestAccess` for that.
- **ReadOnlyDrift** compares DeviceState with the current primary users. It respects fleet filters, ignores
  completion protection and never queries sign-in candidates. It reports `Integrity-Match`, `Integrity-Drift` or
  `Integrity-NoBaseline` to the output and optional report, and names records locked by `ProtectManualChanges`. Drift
  means the current primary-user ID differs from the saved user ID (the user the script last set or confirmed), not
  that a different user is now most frequent in sign-in logs. Devices without a saved user are not
  treated as matches. It requires DeviceState.
- **TestSingleDevice** always tests the Intune assignment (it reapplies the device's current primary user, so no
  different user is assigned); when DeviceState is available, it also temporarily changes and restores the
  corresponding DeviceState variable. Without DeviceState, the Intune test still runs and reports that DeviceState
  was not tested.
- **TestAccess** checks that everything the Prod modes need is reachable, without changing any device. Each check
  is reported as `TestAccess-Passed`, `TestAccess-Warning` or `Failed`. A failed check never stops the run: all checks
  are executed, and the failures are listed together in one warning at the end and in the report as `Failed` (the job
  itself still completes, so read the warning or the report summary to see the result):
  - *Microsoft Graph*: reads one managed device, one sign-in, one group and one user.
  - *Clear group* (only when `ClearPrimaryUserGroupId` is set): resolves the group and counts its device members.
  - *Log Analytics* (only when `UseLogAnalyticsLookup` is on): tokens, workspace and read permission, then
    `SigninLogs` and `AADNonInteractiveUserSignInLogs`. A table without queryable data is a **warning**, because the
    Microsoft Graph sign-in lookup then takes over. With the Basic Logs opt-in, a table the query API cannot read is
    checked through the search API for the last day only, to keep the billed scan small.
  - *DeviceState*: adds a synthetic record (device ID `ffffffff-ffff-4fff-8fff-ffffffffffff`, in
    `PrimaryUserState_f`), modifies it and deletes it, and reads each step back from the Automation variable. The
    original value of the variable is always restored afterwards, also when a step fails, and the restore is verified.
    Absent DeviceState variables fail this check. Run it when nothing else is writing DeviceState.
  - The permission to remove a primary user is only proven by a real `ProdAll` run, because testing it would change
    a device. `-WhatIf` only reports what would be tested in DeviceState.
- **FixPurgeDeviceState** erases DeviceState, for troubleshooting and fixing errors. A runbook can only set existing
  Automation variables, not delete them, so each of the 16 `PrimaryUserState_0..f` variables is overwritten with the
  empty document `{"schemaVersion":1,"devices":{}}`, the value they are created with. They stay valid and encrypted,
  and no other variable is touched. The old content is read only to report how many devices each variable held, and
  is not validated, so **malformed or partial content can be purged** (it is the recovery for the "Cannot load
  Automation variable" and "Incomplete Automation state" errors). Each write is verified by reading it back. A
  variable that is already empty is left alone (`Correct`), a reset one is reported as `Success-Purged`, and a
  variable that cannot be written (for example one that does not exist yet) is reported as `Failed`, the others still
  run, and a warning says the purge is only partial. The mode needs no Graph sign-in and reads no devices. It must
  run in Azure Automation, because that is where the variables are; elsewhere it stops with a message.
  - **Safety:** it is irreversible and runs as soon as it is started, so preview it first with `-WhatIf`, which
    lists which variables would be reset and writes nothing. Take a backup of DeviceState first if you may need it
    (encrypted values cannot be read in the portal, so export them with a runbook).
  - **What is lost:** the Processed flags, so `ProdNew` processes every device again; the saved users, so
    `ReadOnlyDrift` reports `Integrity-NoBaseline` until the next Prod mode refreshes them; the **manual-change
    locks**, so a device locked by `ProtectManualChanges` is no longer protected; and `firstSeenUtc`, so
    the grace period restarts for devices where Intune gives no `enrolledDateTime`. Devices that have an enrollment
    date are not affected by the grace period. Run it when nothing else is writing DeviceState.
  - `ProdInitial` does the same purge for you before it processes the devices, but only when DeviceState is available
    (it continues without it when all 16 variables are absent), and it stops instead of continuing when a variable
    cannot be reset.
- **FixCleanDeviceState** removes the DeviceState records of devices that no longer exist in Intune, so DeviceState
  stays small (the 16 variables hold 1,048,576 characters each) and fast. It compares every record with the **full,
  unfiltered** list of Intune managed devices, so the OS, activity and name filters are ignored: a device outside
  them keeps its record. Each removed record is reported `Success-Cleaned`; `-WhatIf` previews it and writes nothing.
  It refuses to run, and removes nothing, when the device list is empty, so a failed lookup can never wipe
  DeviceState. It requires DeviceState and a Graph sign-in.

Migration from the 2.x run modes:

| 2.x mode | 3.0.0 mode |
| --- | --- |
| `ReadOnlyInitial` | `ReadOnlyProdInitial` |
| `ReadOnlyProduction` (default) | `ReadOnlyProdNew` (default) |
| `ReadOnlySnapshot` | `ReadOnlyDrift` |
| (none) | `ReadOnlyProdAll` (new) |
| `TestBaselineAccess` | `TestAccess` (now also checks Graph, the clear group and Log Analytics, and needs a Graph sign-in) |
| `TestSingleDevice` | `TestSingleDevice` (unchanged) |
| `FixPurgeBaseline` | `FixPurgeDeviceState` |
| (none) | `FixCleanDeviceState` (new) |
| `RunInitial` | `ProdInitial` |
| `RunProduction` | `ProdNew` |
| `RunReconcile` | `ProdAll` (now locks manual changes by default; use `-ProtectManualChanges $false` for the old behavior) |

The saved data is unchanged: the same `PrimaryUserState_0..f` variables are used, and existing records stay valid.
Records only gain an optional `locked` flag. Older removed modes and parameters (`ReadOnlyPass`, `ReadOnlyCompare`,
`Initial`, `Production`, `PurgeState`, `ReadSetBaseline`, `SaveState`, `KeepState`, `Testmode`, `PreviewMode`) are
still removed.

```powershell
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ReadOnlyProdNew
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ReadOnlyProdInitial
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ReadOnlyProdAll -ClearPrimaryUserGroupId 'SharedComputers'
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ReadOnlyDrift
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode TestAccess
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode TestSingleDevice -IncludeDeviceNames @('TEST-')
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode FixPurgeDeviceState -WhatIf
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode FixPurgeDeviceState
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode FixCleanDeviceState -WhatIf
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode FixCleanDeviceState
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ProdInitial -WhatIf
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ProdInitial -EnrollmentGracePeriodDays 3
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ProdNew -EnrollmentGracePeriodDays 3
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ProdAll -EnrollmentGracePeriodDays 3 -ProtectManualChanges $true -ClearPrimaryUserGroupId 'SharedComputers'
```

### Device and candidate-user name filters

`IncludeDeviceNames`, `ExcludeDeviceNames`, `IncludeDeviceGroupNames`,
`ExcludeDeviceGroupNames`, `IncludeUserNames`, `ExcludeUserNames` and `KeepUserNames`
accept arrays of strings. Matching is case-insensitive and culture-independent:

- Plain strings use **contains** matching, not exact or starts-with matching.
- A pattern containing `\`, `^`, `$`, `*`, `+`, `?`, `(`, `)`, `[`, `]`, `{`, `}` or `|`
  is automatically interpreted as a .NET regular expression.
- Dots alone do **not** trigger regex detection: `anna.smith@contoso.com` is a literal substring.
  Use anchors such as `^...$` to explicitly express an exact regex match, escaping literal dots.
  Automatic detection cannot distinguish every possible literal name from regex; escape regex
  metacharacters when they should be literal, for example `PC\(Lab\)`.
- Any include pattern may match (OR); empty include lists allow all names. Any exclusion wins.
  Empty/whitespace patterns and invalid regex are errors before authentication. Regex matches have
  a one-second timeout; timeout errors fail the operation instead of silently ignoring a filter.
- User names mean **UPNs**, not display names. User filters affect eligible sign-in candidates,
  not which existing primary users are protected. `KeepUserNames` protects current owners using
  the same case-insensitive literal/regex rules. An empty list protects no accounts.
- User filters run before ranking for both Graph and Log Analytics. In Log Analytics, filtered
  runs return per-device/per-user aggregated counts for local .NET filtering, then calculate the
  winner and confidence using eligible users only. This can return more rows than the unfiltered
  one-winner-per-device query, but does not add API requests or download individual sign-ins.
  Without user filters, the existing server-side ranking is retained.
- Device filters apply to fleet selection, including ReadOnlyDrift and TestSingleDevice. User candidate filters
  do not apply to ReadOnlyDrift or TestSingleDevice because those modes do not select a sign-in candidate.
  Group filters match group display names using the same literal/regex rules, then select devices
  through transitive group membership. A device must pass both device-name and group inclusion
  filters when both are configured; membership in any excluded matching group takes precedence.
  No matching inclusion groups means no eligible devices.

### Generic Graph batch helper (breaking return-format change)

Normal primary-user updates and TestSingleDevice now use `Invoke-MgGraphRequestBatch`; the dedicated
`Set-IntunePrimaryUserBatch` function is removed. The generic function retains its endpoint/method/body,
query, filter, property, no-object-ID URL and batch-size parameters.

Its output is now a case-insensitive dictionary keyed by each input object's `id`, **not an array of
successful response bodies**. Every input receives `Id`, `Success`, `Status`, `Message`, `Body`,
`Headers` and `Attempts`. `Status` preserves the HTTP status, including explicitly accepted idempotent
errors; zero means no valid HTTP status was available. Callers must inspect `Success`; HTTP 200 for the
outer batch does not prove every subrequest succeeded. GET collection bodies and `@odata.nextLink`
are retained in `Body`, but the helper does not follow subrequest pagination automatically.

- Input IDs must be nonempty and unique, case-insensitively. Validation and JSON serialization finish
  before any requests are sent. Empty input returns an empty dictionary without making a request.
- Up to 20 requests are sent per batch. Each object's `body` overrides `GraphBody`, including explicit
  null/empty values. GET/DELETE requests omit bodies and content-type headers.
- Only pending requests are retried: transport failures, missing/duplicate/malformed responses, and
  HTTP 408, 429, 500, 502, 503 and 504. Permanent failures such as 400/401/403/404/409 return explicit
  failed results without aborting other devices. Unknown response IDs are warned about and ignored.
- `GraphMaxRetry` is additional retry rounds after the first attempt; zero disables retries.
  Numeric and HTTP-date `Retry-After` values are honored for subrequest and supported outer HTTP
  errors. Only the fallback exponential backoff is capped at 60 seconds, not server-requested delays.
- A POST 400 "already exists" error is accepted only with `GraphTreatAlreadyExistsAsSuccess`.
  Both primary-user callers explicitly enable this for relationship creation.
  `GraphTreatNotFoundAsSuccess` optionally accepts DELETE 404; other errors remain failures.
  The former generic helper's broad duplicate/conflict and DELETE 400 message heuristics are removed.
- Retrying an ambiguous POST transport failure can repeat an operation. Reuse this helper for
  operations that are safe to retry; the idempotence switches do not make arbitrary POSTs idempotent.

Example for a generic read:

```powershell
$results = Invoke-MgGraphRequestBatch -GraphMethod GET -GraphObject users `
    -GraphObjects @([pscustomobject]@{ id = 'USER-OBJECT-ID' }) -GraphProperties id,userPrincipalName
$result = $results['USER-OBJECT-ID']
if (-not $result.Success) { throw $result.Message }
$result.Body
```

### Runtime and memory optimizations

- Inclusion and exclusion group filters share one group listing. Each matching group's transitive
  members are fetched once, even when its name matches both lists.
- Managed devices are processed page by page. Only devices passing name and group filters are retained;
  streaming retains an ID set to avoid duplicates if pagination restarts. These client-side filters
  reduce memory, not managed-device Graph requests.
- Reconciliation removes already-Processed devices (ProdNew), clear group devices, locked devices and protected current owners before sign-in
  lookup. Protected outcomes are still reported/saved as before; ReadOnlyDrift still includes protected owners.
  Every reconciliation mode skips sign-in lookup when no eligible Entra device IDs remain, with an
  explicit job-output message. Devices lacking an Entra device ID cannot match sign-in activity.
- Graph sign-ins are discarded immediately when their Entra device ID is outside the eligible set.
  User matching is bypassed entirely when both candidate-user filter lists are empty. Graph sign-in
  downloads still cover the OS/time scope; this optimization reduces local work and retained counts.
- **Graph and Log Analytics candidate rules:** both lookups require `MinimumSignInCount` sign-ins (default 5)
  and `MinimumConfidencePercent` of the device's counted sign-ins (default 50). They replace
  `LogAnalyticsMinimumSignInCount` and `LogAnalyticsMinimumConfidencePercent`; the old names still work as aliases.
  Previously the Graph lookup had no thresholds, so a device with a single sign-in could change user. The Graph
  lookup now fails the run when a request fails or an expired skip token cannot be recovered, instead of
  warning and ranking incomplete counts (Log Analytics already behaves this way). A probe or chunk that
  succeeds with no sign-ins is still fine. Interactive Windows sign-ins register a device before the user
  filters apply, so the Windows Fallback app is not used for devices whose interactive users are filtered out.
- **Identical ranking in both lookups:** one fixed sign-in window `[start, end)` is computed once per run in whole
  UTC seconds and used by Log Analytics (`TimeGenerated >= start and < end`, no `ago()`) and by the Graph probe and
  every 7-day chunk (`createdDateTime ge start and lt end`), so nothing is missed or counted twice at a chunk
  boundary. Sign-ins are counted per device by user ID (by UPN only when a sign-in has no user ID), so a renamed
  UPN stays one user, and the reported UPN and user ID come from the user's newest sign-in. The top user has the most
  sign-ins, then the newest sign-in, then the lower lowercase user key, so the result never depends on arrival order.
  Differences that remain are data, not logic: Log Analytics export delay and retention, which sign-in categories the
  diagnostic setting exports (the non-interactive table must be exported for the Android, iOS, macOS and Windows
  Fallback rules to find anything), and `TimeGenerated` versus `createdDateTime`. Both lookups match macOS devices with
  the operating-system prefix `MacOs` (KQL `startswith`, Graph `startsWith`); KQL `has` is not usable here because it
  matches whole terms only.
- **Graph fallback when Log Analytics lacks a required table:** the Windows rule reads `SigninLogs`, and the Android,
  iOS and macOS rules only match non-interactive sign-ins, which live in `AADNonInteractiveUserSignInLogs`. `Android`,
  `iOS`, `macOS` and `All` need the non-interactive table, and `Windows` and `All` need `SigninLogs`. With
  `UseLogAnalyticsLookup` on, the script first checks that each required table has rows in the sign-in window. If one
  has none, it writes a warning naming the table and the whole sign-in lookup uses Microsoft Graph instead. A table
  counts as having no data when it is empty, was never exported
  (the Entra diagnostic setting must send the category), does not exist, or is on the **Basic Logs plan**: the Log
  Analytics query API refuses Basic tables (`UnsupportedApiQueryValidationError`). Querying one needs the separate
  search API and is billed per GB scanned, which would be costly for an hourly run over a table that is often the
  largest in the workspace. Permission, throttling and timeout errors during the check stop the run, so a broken
  workspace is never read as an empty table. A Graph fallback is slower than Log Analytics for large tenants.
- **Windows only needs the non-interactive table for the Windows Fallback app:** with `OperatingSystems` set to
  `Windows` only, `SigninLogs` is the only required table. `AADNonInteractiveUserSignInLogs` is optional because it
  only feeds the Windows Fallback app, which covers Windows devices that have no interactive Windows sign-ins. When it
  has no queryable data the script writes a warning, leaves it out of the query and keeps using Log Analytics; Windows
  devices without interactive sign-in logs are then reported `Skipped-NoLogs`, where a Graph lookup would have used the
  fallback app. To cover those devices, export the non-interactive category, opt in to the Basic Logs search API, or set
  `UseLogAnalyticsLookup` to `$false`.
- **Opt-in for Basic Logs tables (`LogAnalyticsQueryBasicTables`, default `$false`):** large tenants can read a
  required table that is on the Basic or Auxiliary plan through the Log Analytics **search API** (`/search`) instead of
  the Graph fallback. The script first tries the query API, and only when that fails it tries the search API; if
  that returns data, all queries of the run go to `/search`. Queries that include a Basic table support full KQL, but
  only cover **30 days at most**, so with a longer `SignInsTimeSpan` the script warns and uses Graph. Only the
  workspace scope is supported, which is what the script already uses.
  - **Cost:** queries on Basic and Auxiliary tables are billed per GB of data **scanned** (meter *Search Queries
    Scanned*); queries on Analytics tables are included in the ingestion price. The script always scans the whole
    window, because a primary user is the top user over all of it. Cost per run is the table's ingested volume in the
    window times the per-GB rate for your region (see the Azure Monitor pricing page or Cost Management for the
    current rate; the script does not assume one). As a guide, a table that ingests 7.3 GB per day (220 GB in 30
    days) is scanned about 220 GB per run with a 30-day window, 51 GB with 7 days and 7.3 GB with 1 day. At one run
    per hour that is about 5.3 TB per day (30 days) or 1.2 TB per day (7 days), so lower `SignInsTimeSpan` and
    run less often before opting in. In a Microsoft Sentinel workspace the query can be billed on Sentinel meters.
  - **Cheaper options:** for hourly runs, a summary rule that aggregates the Basic table into an Analytics table scans
    each hour of data only once; or run the opt-in once a day and keep the hourly runs on the Graph lookup.
- Log Analytics scopes of up to **1,000 unique eligible device IDs** add a device filter before KQL
  aggregation. Above that internal threshold, verbose output announces local result filtering rather
  than expanding query text or issuing extra batches. Local scope checks remain in place in both cases.
  The threshold bounds query construction; it is not an Azure service limit.
- With candidate-user filters, Log Analytics ranking uses one dictionary pass over aggregated rows,
  tracking total eligible sign-ins and the winner per device. It avoids intermediate `Group-Object`
  collections and per-device sorts. Highest count wins, with latest sign-in breaking ties; minimum
  count and confidence checks remain unchanged.
- Memory cleanup now logs managed memory without forced full collections or finalizer waits.
  Streaming's internal `GraphStreamGcInterval` defaults to zero (automatic runtime collection);
  a positive value remains an opt-in helper setting. Device-selection temporary references are
  released even in ReadOnlyProdNew/WhatIf mode.

These optimizations are regression-tested with mocked APIs, not benchmarked against a live tenant.
Compare job duration and peak memory with equivalent scope and sign-in windows before estimating savings.

```powershell
.\Set-IntunePrimaryUsers.LAW2.ps1 -RunMode ReadOnlyProdNew `
    -IncludeDeviceNames @('LAP-', '^DESK-\d+$') `
    -ExcludeDeviceNames @('SHARED', 'KIOSK') `
    -IncludeDeviceGroupNames @('Corporate Laptops') `
    -ExcludeDeviceGroupNames @('^INTUNE - KIOSK$') `
    -IncludeUserNames @('@contoso.com', '@fabrikam.com') `
    -ExcludeUserNames @('^admin-', '^svc-', 'enrollment@')
```

**Filter parameter migration (old names are removed, without aliases):**

| Former parameter | Replacement |
| --- | --- |
| `IncludedDeviceNames` | `IncludeDeviceNames` |
| `ExcludedDeviceNames` | `ExcludeDeviceNames` |
| `ValidUserUpnRegex` | `IncludeUserNames` |
| `ReplaceUserAccounts` | `ExcludeUserNames` |
| `KeepUserAccounts` | `KeepUserNames` |
| `IncludedGroupRegex` / `IncludedDeviceGroupsNames` | `IncludeDeviceGroupNames` |
| `ExcludedGroupRegex` / `ExcludedDeviceGroupsNames` | `ExcludeDeviceGroupNames` |

Review existing values when migrating: device prefixes now match anywhere unless anchored with `^`.
Account wildcards must become valid regex, for example `admin*` becomes `^admin.*` and
`*@contoso.com` becomes `@contoso.com` (literal contains) or `^[^@]+@contoso\.com$` (regex).
Unanchored plain strings in the former UPN regex setting now match literal substrings.
Group filters also use literal substrings unless regex metacharacters are detected; escape literal
dots in explicit group regex expressions. No `ReplaceUserNames` parameter is needed: `ExcludeUserNames`
already prevents matching accounts from becoming candidates, while `KeepUserNames` protects current owners.
The former protection wildcards also require migration: `monitor*` becomes `^monitor.*`, for example.
Use `^monitoring@contoso\.com$` for an exact protected UPN; plain `monitoring` protects any UPN containing it.
Invalid protection patterns fail before authentication, and protection-match timeouts stop processing.

TestSingleDevice no longer accepts `TestDeviceId` or `TestUserId`. It uses the existing OS/activity/name/group
filters and selects the first eligible Windows device ordered by Intune ID, requiring a current primary user
and excluding KeepUserNames matches. If protected-account filters are configured but a device's UPN is
missing, that device is also excluded. No eligible device is an explicit failure, not a successful skipped test.
Use name/group filters to narrow the scope to test devices. Completion state does not exclude devices.

It reads the selected device's current primary-user relationship immediately before the test, reapplies
**that same user**, verifies the relationship, then writes/verifies temporary metadata and restores the
exact original partition JSON in `finally`. It never intentionally assigns a different user or removes a
relationship. A missing/ambiguous current relationship fails before writes. No sign-in candidate lookup
or tenant-wide user lookup is performed.

**Test limitation:** this exercises a same-user write request, not a genuine reassignment. The existing
batch helper treats an "already exists" response as success; this result does not prove a different-user
change would succeed. Final relationship verification reports drift but does not overwrite a concurrent
manual assignment. Metadata restoration is attempted even if Intune verification fails.
Verification polls up to 12 times, five seconds apart; propagation can exceed this window and cause a
reported failure. Failures include the device/current user ID or variable name for investigation.

**Temporary is not a guarantee:** stopping/terminating the job can prevent `finally` from running.
Use a maintenance window with no competing device/metadata writers. Before running, retain a secure backup
of state JSON outside the job; encrypted values cannot be read directly in the portal. If interrupted,
inspect the logged selected device and partition, restore the affected variable's original JSON from backup,
and verify the device relationship before resuming schedules. The warning logs the current user ID and
partition name, but no durable automatic recovery service or backup is created.

Before enabling state, an administrator must create **16 encrypted String variables** in
the executing Automation account: `PrimaryUserState_0` through `PrimaryUserState_9`
and `PrimaryUserState_a` through `PrimaryUserState_f`. Initialize **each** with:

```json
{"schemaVersion":1,"devices":{}}
```

No Az modules or additional Azure RBAC permissions are required by the runbook to use
these precreated assets. Only the administrator provisioning them needs creation permissions.
Stateful runs validate all partitions before Graph processing; missing or malformed state fails the run.
ProdNew, ProdAll, ReadOnlyProdNew, ReadOnlyProdAll and TestSingleDevice use the all-absent/command-unavailable fallback described above, and so does ProdInitial after its purge.
Partitions are selected by the first hexadecimal character of the Intune managed-device ID.
Each record stores the last outcome, observed/set user ID, evaluation UTC timestamp, a
latched `completed` flag (shown as Processed), `baselineUserId` (the user the script last set or confirmed) from the last
successful update/correct evaluation, and an optional `locked` flag set by `ProtectManualChanges`.
A failed reevaluation does not replace that saved user. Existing schemaVersion 1 records are
supported: successful legacy records use their saved user ID; legacy completed records whose last outcome
was unsuccessful have no recoverable saved user and report Integrity-NoBaseline until refreshed.
Reenrollment with a new Intune ID is processed independently.
To make ProdNew process an existing device again, an administrator must remove its record from the
corresponding variable; do not clear the entire partition unless that is intended. ProdInitial processes every
device after purging the whole DeviceState, and FixPurgeDeviceState clears it without processing anything.

Only changed partitions are written, after every 100 recorded outcomes and at normal finalization.
WhatIf can read/filter state but never write it. Checkpoints are not transactional across
partitions or with Graph; an abrupt termination can leave some outcomes unsaved, so the next run
reconciles the actual primary user. Read/write and size-limit errors fail explicitly; oversized JSON
is never truncated. Each variable is limited to 1,048,576 characters.
Use a **single writer**: overlapping jobs or other runbooks updating these same variables can lose
changes. Use separate Automation accounts for independent state registries. Records absent from a
filtered run are retained; no automatic pruning or state migration is performed.

## Intune - Drive Mapping.ps1 ([Remediation-MapDrivesCloudNative.ps1](<Remedations/Remediation-MapDrivesCloudNative.ps1>))
> [!IMPORTANT]
> Renamed to [Map-DrivesCloudNative.ps1](<Map-DrivesCloudNative.ps1>)

This script will map drives and printers for cloud native devices
It can be used as both script and remediation script in Intune.
I prefer to use it as a remediation script to be able to update with new versions.

### Description
This script maps network drives or printers for cloud-native (Entra ID joined) Windows devices.
When run as SYSTEM (via Intune), it creates a scheduled task that runs as the logged-in user.
The scheduled task executes on logon and network connection events to map drives/printers.
Group memberships are queried via LDAP to determine which mappings apply to the user.

## Intune - Printer Mapping.ps1 ([Remediation-MapPrintersCloudNative.ps1](<Remedations/Remediation-MapPrintersCloudNative.ps1>))
> [!IMPORTANT]
> Renamed to [Map-PrintersCloudNative.ps1](<Map-PrintersCloudNative.ps1>)

This script will map drives and printers for cloud native devices
It can be used as both script and remediation script in Intune.
I prefer to use it as a remediation script to be able to update with new versions.

### Description
This script maps network drives or printers for cloud-native (Entra ID joined) Windows devices.
When run as SYSTEM (via Intune), it creates a scheduled task that runs as the logged-in user.
The scheduled task executes on logon and network connection events to map drives/printers.
Group memberships are queried via LDAP to determine which mappings apply to the user.

## [Intune-Wrapper-ToAddRemovePrograms.ps1](<Intune-Wrapper-ToAddRemovePrograms.ps1>)
Script for Intune to build an app that show in Add/Remove Programs from a PowerShell Script

### Description
This script will act as a wrapper for PowerShell script.
It will copy the script and icon to program files and add the necessary registry keys to show up in Add/Remove Programs.
The PowerShell based app can be installed, uninstalled and reinstalled from Add/Remove Programs and also show the app version and icon.

## [Wrap-PSScriptToAddRemovePrograms.ps1](<Wrap-PSScriptToAddRemovePrograms.ps1>)
Script for Intune to build an app that show in Add/Remove Programs from a PowerShell Script

### Description
This script will act as a wrapper for PowerShell script.
It will copy the script and icon to program files and add the necessary registry keys to show up in Add/Remove Programs.
The PowerShell based app can be installed, uninstalled and reinstalled from Add/Remove Programs and also show the app version and icon.

## [Map-DrivesCloudNative.ps1](<Map-DrivesCloudNative.ps1>)
Maps Intune-managed cloud-native drives or printers by scheduled task, manual run, or remediation workflow.

### Description
This script deploys and runs a drive-mapping or printer-mapping solution for Entra ID joined / cloud-native Windows devices.
It supports Intune Win32 app install, Intune remediation, elevated manual install/repair, normal user manual execution, and uninstall.

During install or remediation, the script stages itself into the application folder, registers a hidden scheduled task that runs in user context,
writes a launcher script, stores a version marker, and optionally registers the solution in Add/Remove Programs with icon, shortcuts,
uninstall support, and modify/reinstall support.

During user execution, the script can either trigger the deployed scheduled-task worker with a one-shot GUI override or run the mapping logic directly.
Mapping applicability is determined from configured AD group names collected through LDAP after a DC Locator check. If no domain controller is reachable,
the script aborts mapping instead of continuing with incomplete group data. Optional stale drive or printer cleanup is also supported.
## [Map-PrintersCloudNative.Ps1](<Map-PrintersCloudNative.Ps1>)
Maps Intune-managed cloud-native drives or printers by scheduled task, manual run, or remediation workflow.

### Description
This script deploys and runs a drive-mapping or printer-mapping solution for Entra ID joined / cloud-native Windows devices.
It supports Intune Win32 app install, Intune remediation, elevated manual install/repair, normal user manual execution, and uninstall.

During install or remediation, the script stages itself into the application folder, registers a hidden scheduled task that runs in user context,
writes a launcher script, stores a version marker, and optionally registers the solution in Add/Remove Programs with icon, shortcuts,
uninstall support, and modify/reinstall support.

During user execution, the script can either trigger the deployed scheduled-task worker with a one-shot GUI override or run the mapping logic directly.
Mapping applicability is determined from configured AD group names collected through LDAP after a DC Locator check. If no domain controller is reachable,
the script aborts mapping instead of continuing with incomplete group data. Optional stale drive or printer cleanup is also supported.

