# Secrets defense in depth: guardrail first, history sweep second

A from-scratch reference implementation of the pattern, built for learning and
demonstration. It recreates, in generic form, a layered secret-scanning
pattern; it contains no employer's configuration, counts, or code.

Assisted-by: Muse

## The problem

A single secret scanner at a single point in the workflow always has cracks:

* A push-time check only sees repositories and developers it actually runs
  for. Secrets committed before it existed, or with hooks bypassed
  (`git commit --no-verify`), are already in history.
* Any detector set has blind spots. A credential format the push-time
  scanner's rules do not recognize sails through a guardrail that is working
  exactly as designed.
* A finding that lands in a dashboard nobody watches changes nothing.
* Rotation replaces the credential, but the account that leaked it is
  still standing. If that account is the compromised thing, the fresh
  credential leaks the same way the old one did.

## The pattern: two lines of defense, one detector set, loud notification

1. **Line 1 — the guardrail** (`guardrail.py`). Scan staged content before
   commit (pre-push hook or first CI job) and block on findings. Cheapest
   moment to fix a mistake: before it enters history.
2. **Line 2 — the history sweep** (`history_scan.py`). Periodically walk the
   *entire* git history of every repository with the **same detectors** and
   attribute each finding to the commit that introduced it. This catches
   what the guardrail missed, whenever and however it got in. A history
   finding is treated as exposed: the response is **rotation**, not just
   deleting the line.
3. **Notification that cannot be ignored** (`notify.py`). Every finding
   becomes an incident payload with two halves: a *ticket* (tracked,
   assigned, auditable) and a *page* (someone is woken up; an escalation
   policy owns it until it is fixed). History findings page at critical
   severity; guardrail blocks page as warnings. Payloads carry only a
   redacted preview — the notification must never become a second leak.

Because both lines share one detector module (`patterns.py`), improving a
detector improves both, and the sweep continuously audits the guardrail:
anything the sweep finds in recent commits is a guardrail gap to close.

### Line 3: identity response

Detection says a secret leaked. It does not say whose account an
attacker can now walk in with. **Identity response**
(`identity_response.py`) resolves the identity behind a finding
(commit author, credential metadata, repo ownership mapping) to a
directory identity, and disables that account while the credential is
rotated: cloud-only accounts through Microsoft Graph, on-prem and
hybrid accounts through a disabled-identities list consumed by a
Group Policy distributed script that calls `Disable-ADAccount` (see
`gpo/README.md`). It is built to be safe to automate: dry-run by
default, protected accounts (break-glass, tier-0, allowlisted service
accounts) are never auto-disabled and go to dual approval instead,
every disable is time-boxed, and every decision lands in an audit
sink. Restoration is training-gated: a disable assigns the owner a
safe-secrets-handling task in Workday, and re-enable checks that task
first, so access comes back when the training is done, not just when
a timer runs out (a security approver can override, audited). Full
design: `docs/identity-response.md`.

Not every credential belongs to a person: a router
(`response_router.py`) classifies each finding, and machine
credentials (access keys, service account tokens, provider tokens,
database passwords) go to the machine responder
(`machine_response.py`): revoke at the issuer first, quarantine
the workload behind an approval gate if it is production-critical,
and audit the exposure window. Runbook:
`docs/kubernetes-response-runbook.md`.

## Architecture

```
 developer ──► git push ──► ┌──────────────┐  finding ──► blocked push
                            │  GUARDRAIL   │
                            │ staged scan  │        same detectors
                            └──────────────┘   ┌───────────────────┐
                                               │     patterns.py   │
 schedule ──► git log -p ──► ┌──────────────┐  └───────────────────┘
 (all repos, all history)    │ HISTORY SWEEP│
                             └──────┬───────┘
                                    │ findings (redacted)
                                    ▼
                             ┌──────────────┐   ticket ──► tracking system
                             │   NOTIFY     │   page   ──► on-call / escalation
                             └──────┬───────┘   (MockSink in this demo:
                                    │            JSON lines to file/stdout)
                                    │ owner resolution
                                    ▼
                             ┌──────────────┐   Graph ────► Entra ID disable
                             │   IDENTITY   │   GPO list ─► AD disable
                             │   RESPONSE   │   Workday ──► training task
                             └──────────────┘   (dry-run by default;
                                                  protected accounts gated;
                                                  re-enable needs the
                                                  training complete)
```

## Run it

```console
$ python3.12 -m venv .venv && .venv/bin/pip install pytest
$ .venv/bin/python -m pytest

$ PYTHONPATH=src python3.12 -m defense_in_depth guardrail /path/to/repo
$ PYTHONPATH=src python3.12 -m defense_in_depth history /path/to/repo \
      --notify-out incidents.jsonl
```

Exit code is 1 when findings exist, 0 when clean — ready for hooks and CI.

## Demo notes

* The detector set is intentionally tiny and readable (AWS key IDs, GitHub
  and Slack tokens, private-key headers, generic assignments with a
  placeholder filter). It demonstrates the system shape, not production
  coverage.
* All test secrets are obviously fake (`AKIAEXAMPLE…`).
* `MockSink` is the integration seam: swap it for a real ticketing/paging
  client and the rest of the system is unchanged.
* Identity response ships with the same seams: a mock directory, a
  mock Graph client, a mock Workday client, and dry-run as the
  default mode. Nothing in the demo can disable a real account.

## Alternatives, and how to choose

| Tool / approach | Strength | Choose it when |
|---|---|---|
| **This pattern** (guardrail + sweep + incident notify, shared detectors) | The *architecture*: two lines, one ruleset, escalation built in | You are designing the program, whatever engines you plug in |
| Gitleaks | Fast open-source scanner, pre-commit and CI friendly | You want a strong guardrail engine without a commercial platform |
| TruffleHog | Deep history scanning, verifies some credentials against live APIs | The second sweep is your priority, and verified-live findings cut triage time |
| Platform push protection (e.g., GitHub push protection, GitLab secret detection) | Native, zero plumbing, blocks at the platform | Your estate lives on one platform and its detectors cover your credential types — but keep a sweep behind it for history and blind spots |
| Commercial platforms (e.g., GitGuardian) | Estate-wide coverage across many repo hosts/languages, managed detectors, ticketing/paging integrations, remediation workflows | The estate spans many groups, hosts, and languages, and the integration + triage workflow matters as much as detection |

How to choose, in order: (1) map your cracks — history debt, bypassed hooks,
unrecognized formats, unwatched dashboards; (2) pick a guardrail engine and a
sweep engine that together cover them, ideally sharing rules; (3) decide the
notification path before the scanner — a finding without an owner and an
escalation is just a log line.

## License

MIT — see `LICENSE`.
