<#
.SYNOPSIS
  Applies the secrets defense-in-depth disabled-identities list to
  Active Directory.

.DESCRIPTION
  Reads the central disabled-identities list (JSON) written by the
  identity response service and acts on each entry:

    action "disable": finds the AD account, disables it with
      Disable-ADAccount, and stamps a marker into an extension
      attribute holding the incident ID and the disable expiry.
    action "enable": re-enables the account with Enable-ADAccount and
      clears the marker.

  Every action is written to the Windows Application event log, so the
  directory side keeps its own audit trail next to the service-side
  JSON audit sink.

  The script is deployed by Group Policy as a scheduled task on a
  tier-0 management host. See gpo/README.md for the deployment design.

  Run it with -WhatIf before the first real run: ShouldProcess is
  supported end to end, and WhatIf mode changes nothing.

.PARAMETER ListPath
  Path to the disabled-identities list, for example a DFS share that
  replicates to every site:
  \\corp.example\dfs\secrets-response\disabled-identities.json

.PARAMETER Server
  Optional domain controller to bind to. Omit to use the default DC
  for the management host's site.

.PARAMETER EventLogSource
  Event log source name. Created on first run if missing (that first
  run needs local administrator rights on the management host).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$ListPath,

    [string]$Server,

    [string]$EventLogSource = "SecretsDefenseInDepth"
)

Import-Module ActiveDirectory -ErrorAction Stop

if (-not [System.Diagnostics.EventLog]::SourceExists($EventLogSource)) {
    New-EventLog -LogName Application -Source $EventLogSource
}

function Write-ResponseLog {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet("Information", "Warning", "Error")]
        [string]$EntryType = "Information",
        [int]$EventId = 4100
    )
    Write-EventLog -LogName Application -Source $EventLogSource `
        -EventId $EventId -EntryType $EntryType -Message $Message
}

if (-not (Test-Path -Path $ListPath)) {
    Write-ResponseLog "Disabled-identities list not found at $ListPath; nothing to do." "Warning" 4104
    return
}

$entries = Get-Content -Raw -Path $ListPath | ConvertFrom-Json
$nowUtc = (Get-Date).ToUniversalTime()

foreach ($entry in $entries) {
    $sam = $entry.samAccountName
    $markerAttribute = $entry.markerAttribute

    $lookup = @{ Identity = $sam; Properties = @("Enabled", $markerAttribute) }
    if ($Server) { $lookup.Server = $Server }
    $user = Get-ADUser @lookup -ErrorAction SilentlyContinue

    if (-not $user) {
        Write-ResponseLog "Incident $($entry.incidentId): account $sam not found in AD; entry skipped." "Warning" 4104
        continue
    }

    $bind = @{ Identity = $sam }
    if ($Server) { $bind.Server = $Server }

    if ($entry.action -eq "disable") {
        if ($entry.expiresAt -and ([datetime]$entry.expiresAt) -lt $nowUtc) {
            # The time box has run out and no enable entry has arrived.
            # Re-enabling is an incident decision, not something this
            # script guesses at, so surface it loudly and move on.
            Write-ResponseLog "Incident $($entry.incidentId): disable entry for $sam expired at $($entry.expiresAt) with no re-enable recorded. Review the incident." "Warning" 4103
            continue
        }
        if (-not $user.Enabled) {
            Write-ResponseLog "Incident $($entry.incidentId): account $sam is already disabled; nothing to do." "Information" 4100
            continue
        }
        if ($PSCmdlet.ShouldProcess($sam, "Disable-ADAccount for incident $($entry.incidentId)")) {
            Disable-ADAccount @bind
            Set-ADUser @bind -Replace @{ $markerAttribute = $entry.markerValue }
            Write-ResponseLog "Incident $($entry.incidentId): disabled account $sam; marker set to '$($entry.markerValue)'; disable expires $($entry.expiresAt)." "Information" 4101
        }
    }
    elseif ($entry.action -eq "enable") {
        if ($PSCmdlet.ShouldProcess($sam, "Enable-ADAccount for incident $($entry.incidentId)")) {
            Enable-ADAccount @bind
            Set-ADUser @bind -Clear $markerAttribute
            Write-ResponseLog "Incident $($entry.incidentId): re-enabled account $sam and cleared the marker." "Information" 4102
        }
    }
    else {
        Write-ResponseLog "Incident $($entry.incidentId): unknown action '$($entry.action)' for $sam; entry skipped." "Error" 4104
    }
}
