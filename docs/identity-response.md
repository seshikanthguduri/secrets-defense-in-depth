# Line 3: identity response

Design for the third layer of the secrets defense-in-depth pattern.
Lines 1 and 2 (guardrail, history sweep) find leaked secrets; the
notify layer opens a ticket and pages a human. This layer answers the
question those layers leave open: whose account is behind the leaked
secret, and can whoever found the secret still use that account?

Like the rest of this repository, this is a from-scratch reference
implementation in generic form: real shapes, mock transports, no
employer's configuration or code.

## Architecture

```
 finding (guardrail or history sweep, redacted preview only)
        │
        ▼
 ┌──────────────┐   ticket ──► tracking system
 │   NOTIFY     │   page   ──► on-call / escalation
 └──────┬───────┘
        │ incident payload carries the identity result
        ▼
 ┌────────────────────────────────────────────────────────────┐
 │                 IDENTITY RESPONSE                          │
 │                                                            │
 │  attribution ──► owner resolution ──► directory identity   │
 │  (credential       (Directory          (AD + Entra ID)      │
 │   metadata,         interface)                             │
 │   commit author,                                           │
 │   repo owners)                                             │
 │                                                            │
 │  safeguards: protected list, dual approval gate,           │
 │  dry-run by default, time-boxed disable, audit sink        │
 └──────┬───────────────────────┬─────────────────────────────┘
        │                       │
        │ cloud-only            │ on-prem / hybrid
        ▼                       ▼
 ┌──────────────┐       ┌───────────────────────────────────┐
 │ Microsoft    │       │ central disabled-identities list  │
 │ Graph        │       │ (JSON on a DFS share)             │
 │ accountEnabled│      └──────────────┬────────────────────┘
 │ = false +    │                      │ consumed by a script
 │ revoke       │                      │ delivered by Group Policy
 │ sessions     │                      │ on a tier-0 management host
 └──────────────┘                      ▼
                              Disable-ADAccount + marker stamp
                              (Entra Connect sync carries the
                               disabled state to Entra ID)
        │
        ▼  on every enforced disable
 ┌────────────────────────────────────────────────────────────┐
 │ Workday training task assigned to the account owner:       │
 │ "Safe secrets handling". Re-enable is gated on it.         │
 └────────────────────────────────────────────────────────────┘
```

## End-to-end flow

1. **Finding.** The guardrail or the history sweep produces a finding
   (detector, path, commit, redacted preview). Notify builds the
   incident: ticket plus page, as before.
2. **Attribution.** The caller supplies what it knows about the
   human behind the finding: credential metadata (the owner recorded
   against the credential), the commit author from git metadata, and
   the repository ownership mapping (CODEOWNERS or equivalent).
3. **Owner resolution.** The resolver checks the sources in trust
   order: credential metadata first (the committer is not always the
   credential owner), then commit author email, then repo owner. The
   result is one directory identity carrying both worlds: AD
   sAMAccountName, Entra ID UPN and object ID. If nothing resolves,
   the identity result is `not_applicable` and the incident proceeds
   on ticket and page alone.
4. **Safeguard checks.** If the identity is protected (break-glass,
   tier-0 admin, allowlisted service account, or on the configured
   protected list), the responder stops: the result is
   `pending_approval`, no directory action happens, and the incident
   page escalates to critical severity because a human decision is
   now on the critical path. Two approvers are required to proceed.
5. **Disable.** In enforce mode, the responder picks one channel per
   identity:
   * On-prem or hybrid: append a disable entry to the central
     disabled-identities list. The Group Policy distributed script
     applies `Disable-ADAccount` and stamps the incident marker into
     `extensionAttribute15`. See `gpo/README.md`.
   * Cloud-only: Microsoft Graph. PATCH the user with
     `accountEnabled=false`, then revoke sign-in sessions so live
     tokens die with the account.
   In dry-run mode (the default) the responder records the intent,
   including the GPO entry it would have written, and touches
   nothing.
6. **Training assignment.** Every enforced disable also creates a
   Workday task for the account owner: complete the safe secrets
   handling training. The task ID is recorded in the audit entry and
   in the incident payload, so the ticket shows exactly what stands
   between the user and getting their account back.
7. **Rotation and investigation** proceed on the ticket, as with any
   history finding: the secret is rotated, the blast radius is
   checked, the guardrail gap (if any) is closed.
8. **Re-enable.** When the incident is ready to close, re-enable runs
   the training gate first (next section), then restores the account
   through the same channel that disabled it: an enable entry on the
   GPO list for on-prem, a Graph call for cloud-only. Both the
   disable and the re-enable write audit entries.

## The restoration gate: training, not just time

A disable carries an expiry (24 hours by default) so an automation
bug cannot lock someone out forever. But expiry alone never restores
access. The disable also has a cause: a person, or a process acting
for a person, put a credential in source control. Restoring the
account the moment a timer runs out fixes the calendar, not the
cause.

So re-enable checks the Workday training task first:

* **Training complete**: re-enable proceeds.
* **Training incomplete**: re-enable returns `blocked`, naming the
  outstanding Workday task ID. The account stays disabled. The
  blocked attempt itself is audited, so repeated poking is visible.
* **Approver override**: a security approver can force the re-enable
  (production is down, the account is a shared on-call identity, the
  training system itself is broken). The override, who made it, the
  reason given, and the task state at the time are all written into
  the audit entry. An override that is not in the audit trail did not
  happen.

The expiry still matters: it is the tripwire that forces a human to
look at the incident (finish the rotation, chase the training, or
override deliberately) instead of the disable quietly becoming
permanent.

## Hybrid sync behavior

Most target estates are hybrid: accounts live in on-prem AD and sync
to Entra ID through Entra Connect.

* Disabling in AD propagates to Entra ID on the next sync cycle
  (30 minutes by default). Until then the cloud side may still show
  the account as enabled, and existing cloud sessions live until they
  expire. If the incident needs the cloud side closed immediately,
  revoke sessions through Graph as a stopgap while sync catches up.
* Cloud-only accounts have no on-prem anchor. Graph is the only
  channel, for disable and re-enable alike.
* One channel per identity, always. Re-enabling a hybrid account in
  the Entra portal while AD still has it disabled just gets
  overwritten by the next sync. The incident ticket states which side
  owns the account state until the incident closes.

## The machine branch: when the credential is not a person

Everything above assumes the leaked credential resolves to a
directory identity. Many do not: cloud access keys, Kubernetes
service account tokens, provider API tokens, database passwords.
There is no account to disable and no one to assign training to.
So Line 3 forks at classification (`response_router.py`): human
credentials go to the identity responder described here, machine
credentials go to the machine responder
(`machine_response.py`), which answers the same question in
machine terms: what can this credential still do, and how fast
does that stop being true?

The machine response runs in a fixed order. **Resolve**: the
credential fingerprint (an identifier, never the secret value) is
looked up in a credential inventory that maps it to its issuer,
owner team, workload, and scope. **Revoke at the issuer first**:
deactivate the access key at the cloud IAM, delete the token
Secret, revoke the token at the provider, because issuer-side
revocation stops the credential everywhere at once. **Quarantine
the workload**: an explicit plan, scale to zero or a quarantine
NetworkPolicy, always ending in a rollout restart, because
env-injected secrets do not update until pods restart. **Audit
the exposure window**: the result carries a structured follow-up
naming the audit source for the issuer (CloudTrail, the
Kubernetes audit log, the provider usage log, the database audit
log), because revocation says nothing about what the credential
did while it was alive.

The safeguards rhyme with the human branch: dry-run by default;
production-critical workloads are never auto-revoked or
auto-quarantined and return `pending_approval` instead; every
action lands in the same audit sink; and restore is verified,
meaning the replacement is issued through the vault and the
quarantine lifted only after the responder checks that the old
credential now fails at the issuer. The operator procedure,
command by command, is in `docs/kubernetes-response-runbook.md`.

## Rollout phases

Roll out in the order that builds trust in the automation. Each phase
has an exit signal, not just a date.

1. **Observe only (dry-run).** The responder resolves owners and
   records what it would do. Compare its decisions against what
   responders actually did on real incidents. Exit signal: resolution
   accuracy is high and every disagreement is understood. This phase
   also flushes out stale ownership mappings, which are the number
   one source of wrong-owner risk.
2. **Enforce for standard users.** Real disables for non-privileged
   accounts, training gate active from day one (turning it on later
   means the first cohort of users got back in without it, and
   everyone after them asks why they cannot). Exit signal: time from
   finding to disable is inside the incident target, and the
   re-enable path (training completion syncing back from Workday)
   has been exercised end to end.
3. **Privileged accounts under dual control.** Protected accounts
   stay on `pending_approval`, but the approval flow is now a
   rehearsed path inside the incident tooling, not an email thread.
   Exit signal: a tabletop exercise has run a tier-0 disable through
   approval, disable, training gate, and re-enable without anyone
   improvising.

Rollback at every phase is the same switch: set the responder back
to dry-run. Disables already applied are re-enabled through the
normal path.

## Risks and mitigations

| Risk | What happens | Mitigation |
|---|---|---|
| Planted-secret denial of service | An attacker commits someone else's leaked credential (or a credential attributed to a victim) to get the victim's account disabled | Protected list and dual approval for privileged accounts; short disable time box; training-gated but fast re-enable for standard users; attribution trust order (credential metadata over commit author) so a drive-by commit does not automatically pin the committer; audit review of repeat targets |
| Wrong-owner resolution | Stale CODEOWNERS or shared credentials resolve to the wrong person, who gets disabled and assigned training | Dry-run phase exists to burn this down before enforcement; `not_applicable` is a safe outcome, never guess; ownership mapping hygiene is a phase 1 exit criterion |
| Automation account compromise | Whoever controls the responder or the GPO list can disable standard users at scale | Responder can only write the list file; the GPO and the automation account are tier-0 assets with restricted delegation; the automation account has no rights in tier-0 OUs; disables are time-boxed and re-enable is quick; every action is in two audit trails (JSON sink and Windows event log) |
| Training gate becomes a bottleneck | A user finishes the incident but waits on training availability or a Workday outage to get access back | Approver override path, audited; training is short and self-paced by design; Workday status is checked live at re-enable, not cached |
| Sync lag confusion | Hybrid account shows enabled in Entra for up to a sync cycle after the AD disable | Documented behavior, session revocation as the stopgap, ticket states which directory owns the account state |
| Alert fatigue on protected accounts | Every protected-account finding pages at critical | That is the intent: protected findings are rare and each one is a genuine decision point. If they are not rare, the protected list is wrong, and that is worth knowing |

## Metrics an org would track

* **Time from finding to disable** (median and p95), split by
  channel: Graph is seconds, the GPO path is bounded by the task
  interval plus sync.
* **Owner resolution rate**: share of findings that resolve to an
  identity, and the `not_applicable` share trending down as
  ownership data improves.
* **Pending approval count and age**: protected-account decisions
  waiting on humans.
* **Re-enable block rate**: how often the training gate stops a
  re-enable, and the median time from disable to training
  completion. This is the behavior-change metric, not a vanity one.
* **Override rate**: overrides as a share of re-enables. A rising
  rate means the gate is friction without learning, or the training
  is unavailable when people need it. Either way it is a signal.
* **Repeat findings per identity**: the same owner appearing again
  after training is the clearest sign the training is not landing.
* **False disable count**: disables reversed as wrong-owner. The
  target is zero, and phase 1 exists to keep it there.
