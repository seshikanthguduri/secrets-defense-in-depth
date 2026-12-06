# Group Policy deployment: the AD side of identity response

This document describes how the Active Directory half of the identity
response (line 3) is deployed in a real Windows estate. The Python
responder never talks to a domain controller directly. It writes
entries to a central disabled-identities list, and Group Policy, the
enterprise Windows policy mechanism, delivers and enforces the script
that acts on those entries: `scripts/Disable-LeakedIdentity.ps1`.

## The moving parts

| Piece | What it is |
|---|---|
| Disabled-identities list | One JSON file, written by the identity response service. Entries carry the sAMAccountName, incident ID, action (disable or enable), expiry, and the marker value to stamp in AD. |
| List share | A DFS namespace share (for example `\\corp.example\dfs\secrets-response\`) so the list replicates to every site and the management host always reads a local copy. Share and NTFS permissions: write for the responder service account only, read for the management host computer account and the automation account. Nobody else. |
| Management host | A tier-0 server (the same tier as domain controllers and the PKI). It runs the consumer script. One per site is fine; the script is idempotent, so two hosts racing the same entry is harmless. |
| GPO | A Group Policy Object that creates the scheduled task and pins the script copy, linked to the OU that holds the management hosts. |
| Automation account | A group Managed Service Account (gMSA) the scheduled task runs as. It holds rights to enable and disable accounts only in the user OUs in scope, and no rights at all in the tier-0 admin OUs. |

## The GPO itself

Create a GPO, for example `SEC-IdentityResponse-Consumer`, with:

* **Group Policy Preferences scheduled task** (Computer Configuration,
  Preferences, Control Panel Settings, Scheduled Tasks): an immediate
  or repeating task that runs
  `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <script> -ListPath <list share path>`
  every 15 minutes, as the gMSA, whether or not a user is logged on,
  with highest privileges on that host.
* **File preference** (or your normal software distribution) to place a
  known-good copy of `Disable-LeakedIdentity.ps1` on the management
  host, so the task never executes a script straight from a writable
  share.
* **Security filtering**: the GPO applies only to the management host
  computer accounts. Remove Authenticated Users, add the management
  host group, and keep "Apply group policy" restricted to it.
* **Link order and scope**: link the GPO to the management hosts OU
  only. It has no business applying anywhere else. Leave block
  inheritance and enforcement at their defaults unless the OU design
  says otherwise; the scoping does the work.
* **Delegation**: editing this GPO is restricted to the small group
  that owns tier-0 policy. Whoever can edit this GPO can run code as
  the automation account, so treat the GPO itself as a tier-0 asset.

Why a scheduled task and not a startup or logon script: the list
changes when incidents happen, not when machines boot or users log on.
A repeating task bounds the time from "responder writes the entry" to
"account disabled" at the task interval plus one run, which is the
number to quote in the incident timeline.

## Permissions, scoped on purpose

* The gMSA gets the "enable/disable account" rights on the in-scope
  user OUs through a delegated ACL, nothing broader. It is not a
  Domain Admin and must never become one for convenience.
* The tier-0 admin OUs and the break-glass accounts are excluded twice:
  once by ACL (the automation account cannot touch them) and once by
  the responder's protected list (it never writes an entry for them;
  those go to dual approval instead). Either control failing alone
  does not cause an automated disable of a privileged account.
* The responder service account can write the list file and nothing
  else in the directory. Compromise of the responder can queue
  disables for standard users, which is why disables are time-boxed
  and re-enable is fast, but it cannot mint directory rights.

## How a disable reaches the directory

1. The responder appends a disable entry to the list on the DFS share.
2. DFS replication carries the file to the site's replica (seconds to
   minutes in a healthy topology).
3. The scheduled task fires (at most 15 minutes later), reads the
   list, finds the account, calls `Disable-ADAccount`, and stamps
   `extensionAttribute15` with `DIDSWEEP|<incident ID>|<expiry>`.
4. Normal AD replication carries the disabled state to every domain
   controller.
5. The script writes each action to the Windows Application event log
   on the management host (event IDs 4100 to 4104), which the SIEM
   already collects.

Total time from finding to disabled account is dominated by the task
interval. If the incident process needs faster, shorten the interval;
the script itself runs in seconds.

## Hybrid identities and Entra Connect sync

Most estates this design targets are hybrid: accounts live in on-prem
AD and sync to Entra ID through Entra Connect (Azure AD Connect).

* **Hybrid account**: disable it in AD, on the path above. Entra
  Connect sync carries `accountEnabled=false` up on the next sync
  cycle (30 minutes by default), so the Entra ID side ends up disabled
  without any Graph call. The gap matters: a synced disable is not
  instant in the cloud, and existing cloud sessions live until they
  expire or are revoked. If the incident needs the cloud side closed
  now, revoke sessions through Graph as an additional step while sync
  catches up.
* **Cloud-only account**: there is no on-prem account, so sync has
  nothing to carry. The responder disables it through Microsoft Graph
  directly (PATCH the user with `accountEnabled=false`, then revoke
  sign-in sessions). No GPO is involved.
* **Re-enable follows the same split**: `Enable-ADAccount` on-prem
  for hybrid (sync re-enables the cloud side), Graph for cloud-only.
  Re-enabling only one side of a hybrid identity creates a sync
  conflict and a confusing half hour; the responder picks one channel
  per identity for exactly this reason.

One sync caveat to plan around: if an account is disabled on-prem and
someone re-enables it in the Entra admin portal first, the next sync
cycle overwrites the portal change with the on-prem state. The
incident ticket should say, in plain words, which side owns the
account state until the incident closes.
