"""Line 3: identity response.

Detection and notification answer "a secret leaked". They do not answer
"whose secret was it, and can whoever found it still use that account".
Line 3 closes that gap: it resolves the human identity behind a finding
and, under safeguards, disables that identity in the directory while the
credential is rotated and the incident is worked.

Two directory paths are supported:

* Entra ID (cloud-only identities): a Microsoft Graph client interface.
  Disabling is a PATCH on the user with accountEnabled=false, plus a
  revoke-sign-in-sessions call so existing sessions die too.
* On-prem Active Directory (hybrid and on-prem identities): the
  responder appends an entry to a central disabled-identities list
  (JSON). A PowerShell script distributed and enforced by Group Policy
  consumes the list on a tier-0 management host and calls
  Disable-ADAccount. Group Policy is the delivery and enforcement
  mechanism; the list is the contract between this service and the
  Windows side. See gpo/README.md and scripts/Disable-LeakedIdentity.ps1.

For hybrid identities the AD disable is the primary action: Entra
Connect sync carries the disabled state up to Entra ID on the next sync
cycle. Cloud-only accounts have no on-prem account to sync from, so
they must be disabled through Graph directly.

Safeguards, because an automated disable is itself an attack surface:

* Dry-run is the default. Nothing is disabled until a deployment
  explicitly switches the responder to enforce mode.
* Protected accounts (break-glass accounts, tier-0 admins, allowlisted
  service accounts) are never auto-disabled. The result is
  pending_approval instead: two humans must approve, and the incident
  pages at critical severity in the meantime.
* Every disable is time-boxed. Each disable carries an expiry, and
  re-enable is a first-class operation. A planted secret must not
  become a cheap way to lock a victim out of their account for long.
* Restoration is training-gated. A disable also assigns the account
  owner a safe-secrets-handling training task in Workday, and expiry
  alone never restores access: re-enable checks the Workday task
  first and stays blocked until the training is complete, unless a
  security approver overrides (the override is written to the audit
  trail). See workday.py.
* Every decision is written to an audit sink as JSON lines, in the same
  spirit as the notify MockSink. Entries carry the redacted preview
  only, never the secret value.

This module is a reference implementation: the directory, the Graph
client, and the audit sink are in-memory mocks behind small interfaces.
Those interfaces are the seam where real clients plug in.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from .notify import dedup_key
from .patterns import Finding
from .workday import STATUS_COMPLETED, TRAINING_TITLE, WorkdayClient

ACTOR = "identity-response-automation"

STATUS_DISABLED = "disabled"
STATUS_PENDING_APPROVAL = "pending_approval"
STATUS_DRY_RUN = "dry_run"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUS_BLOCKED = "blocked"  # re-enable refused: training incomplete

CHANNEL_ENTRA = "entra-graph"
CHANNEL_AD_GPO = "ad-gpo"

# AD attribute the PowerShell script stamps with the incident marker.
MARKER_ATTRIBUTE = "extensionAttribute15"


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Directory identities and owner resolution
# ---------------------------------------------------------------------------


@dataclass
class DirectoryIdentity:
    """One person (or account) as the directory knows them."""

    upn: str  # Entra ID user principal name, e.g. "jdoe@corp.example"
    object_id: str | None = None  # Entra ID object ID, if the account has one
    sam_account_name: str | None = None  # on-prem AD sAMAccountName, if any
    email: str | None = None
    display_name: str = ""
    protected: bool = False  # break-glass, tier-0 admin, allowlisted service account
    account_enabled: bool = True

    @property
    def has_on_prem(self) -> bool:
        return self.sam_account_name is not None

    @property
    def is_cloud_only(self) -> bool:
        return self.sam_account_name is None and self.object_id is not None

    def summary(self) -> dict:
        return {
            "upn": self.upn,
            "object_id": self.object_id,
            "sam_account_name": self.sam_account_name,
            "display_name": self.display_name,
            "protected": self.protected,
        }


class Directory(Protocol):
    """Read-only directory lookups. A real deployment backs this with
    LDAP against AD, Graph against Entra ID, or both."""

    def find_by_email(self, email: str) -> DirectoryIdentity | None: ...
    def find_by_upn(self, upn: str) -> DirectoryIdentity | None: ...
    def find_by_sam(self, sam: str) -> DirectoryIdentity | None: ...


class MockDirectory:
    """In-memory directory for the demo and the tests."""

    def __init__(self, identities: list[DirectoryIdentity]):
        self.identities = identities

    def _find(self, attr: str, value: str) -> DirectoryIdentity | None:
        wanted = value.strip().lower()
        for identity in self.identities:
            candidate = getattr(identity, attr)
            if candidate and candidate.lower() == wanted:
                return identity
        return None

    def find_by_email(self, email: str) -> DirectoryIdentity | None:
        return self._find("email", email)

    def find_by_upn(self, upn: str) -> DirectoryIdentity | None:
        return self._find("upn", upn)

    def find_by_sam(self, sam: str) -> DirectoryIdentity | None:
        return self._find("sam_account_name", sam)


@dataclass(frozen=True)
class Attribution:
    """What the caller knows about who is behind a finding.

    Sources, in the order the resolver trusts them: credential metadata
    (the owner recorded against the credential itself), the commit
    author from git metadata, and the repository ownership mapping
    (CODEOWNERS or an equivalent repo-to-team-to-owner table).
    """

    credential_owner: str | None = None  # UPN or sAMAccountName
    author_email: str | None = None  # commit author email
    repo_owner: str | None = None  # UPN or sAMAccountName


def _lookup_handle(directory: Directory, handle: str) -> DirectoryIdentity | None:
    """A handle containing "@" is treated as a UPN, otherwise a sAMAccountName."""
    if "@" in handle:
        return directory.find_by_upn(handle)
    return directory.find_by_sam(handle)


def resolve_owner(
    attribution: Attribution, directory: Directory
) -> DirectoryIdentity | None:
    """Resolve attribution hints to one directory identity, or None.

    Credential metadata wins over the commit author: the person who
    committed a file is not always the person who owns the credential
    in it (vendored code, pair commits, a pasted example that turns out
    to be real). The repo owner is the last resort.
    """
    if attribution.credential_owner:
        found = _lookup_handle(directory, attribution.credential_owner)
        if found:
            return found
    if attribution.author_email:
        found = directory.find_by_email(attribution.author_email)
        if found:
            return found
    if attribution.repo_owner:
        found = _lookup_handle(directory, attribution.repo_owner)
        if found:
            return found
    return None


# ---------------------------------------------------------------------------
# Entra ID (Microsoft Graph) client
# ---------------------------------------------------------------------------


class EntraClient(Protocol):
    """The two Graph operations the responder needs."""

    def set_account_enabled(self, object_id: str, enabled: bool) -> None: ...
    def revoke_sign_in_sessions(self, object_id: str) -> None: ...


class MockEntraClient:
    """Records Graph calls instead of making them, and tracks the
    enabled state it has been asked to set. Stands in for a real client
    built on PATCH /users/{id} and POST /users/{id}/revokeSignInSessions.
    """

    def __init__(self):
        self.calls: list[tuple[str, str, dict | None]] = []
        self.enabled_state: dict[str, bool] = {}

    def set_account_enabled(self, object_id: str, enabled: bool) -> None:
        self.calls.append(
            ("PATCH", f"/users/{object_id}", {"accountEnabled": enabled})
        )
        self.enabled_state[object_id] = enabled

    def revoke_sign_in_sessions(self, object_id: str) -> None:
        self.calls.append(("POST", f"/users/{object_id}/revokeSignInSessions", None))


# ---------------------------------------------------------------------------
# Active Directory through the GPO channel: the disabled-identities list
# ---------------------------------------------------------------------------


def build_gpo_entry(
    identity: DirectoryIdentity,
    *,
    incident_id: str,
    action: str,
    now: datetime,
    expires_at: datetime | None,
) -> dict:
    """One entry in the central disabled-identities list.

    The Group Policy distributed script (scripts/Disable-LeakedIdentity.ps1)
    consumes entries like this one. The marker value is what the script
    stamps into the AD marker attribute, so an auditor can tie an AD
    account state back to the incident that caused it.
    """
    entry = {
        "action": action,  # "disable" or "enable"
        "samAccountName": identity.sam_account_name,
        "upn": identity.upn,
        "incidentId": incident_id,
        "requestedAt": _iso(now),
        "markerAttribute": MARKER_ATTRIBUTE,
        "reason": "secret attributed to this identity found in a repository",
    }
    if action == "disable":
        entry["expiresAt"] = _iso(expires_at) if expires_at else None
        entry["markerValue"] = (
            f"DIDSWEEP|{incident_id}|{entry['expiresAt'] or 'no-expiry'}"
        )
    return entry


def append_gpo_entry(list_path: str | Path, entry: dict) -> dict:
    """Append an entry to the central list file, replacing any earlier
    entry for the same account and action so the list stays current."""
    path = Path(list_path)
    entries: list[dict] = []
    if path.exists() and path.read_text(encoding="utf-8").strip():
        entries = json.loads(path.read_text(encoding="utf-8"))
    entries = [
        e
        for e in entries
        if not (
            e.get("samAccountName") == entry["samAccountName"]
            and e.get("action") == entry["action"]
        )
    ]
    entries.append(entry)
    path.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    return entry


# ---------------------------------------------------------------------------
# Audit sink
# ---------------------------------------------------------------------------


class AuditSink:
    """JSON-lines audit trail, modeled on the notify MockSink.

    Writes one entry per line to `out_path`, or keeps entries in memory
    when `out_path` is None. Returns every entry it recorded, for tests.
    Entries never contain the secret value, only the redacted preview.
    """

    def __init__(self, out_path: str | Path | None = None):
        self.out_path = Path(out_path) if out_path else None
        self.entries: list[dict] = []

    def record(self, entry: dict) -> dict:
        self.entries.append(entry)
        if self.out_path:
            with self.out_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry


# ---------------------------------------------------------------------------
# The responder
# ---------------------------------------------------------------------------


@dataclass
class IdentityResponseConfig:
    mode: str = "dry-run"  # "dry-run" (observe only) or "enforce"
    disable_ttl_hours: int = 24  # every disable is time-boxed
    protected_accounts: frozenset[str] = frozenset()  # extra UPNs / sAMAccountNames
    gpo_list_path: str | Path | None = None  # central disabled-identities list


@dataclass
class IdentityResult:
    """The outcome of one identity response, attached to the incident."""

    status: str  # disabled / pending_approval / dry_run / not_applicable / blocked
    finding_id: str
    identity: DirectoryIdentity | None
    channel: str | None  # CHANNEL_ENTRA or CHANNEL_AD_GPO
    expires_at: datetime | None
    detail: str
    gpo_entry: dict | None = None
    training_task_id: str | None = None  # Workday task gating restoration

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "finding_id": self.finding_id,
            "channel": self.channel,
            "expires_at": _iso(self.expires_at) if self.expires_at else None,
            "detail": self.detail,
            "training_task_id": self.training_task_id,
            "identity": self.identity.summary() if self.identity else None,
        }


class IdentityResponder:
    """Resolve a finding to an identity and respond under safeguards."""

    def __init__(
        self,
        directory: Directory,
        entra_client: EntraClient | None = None,
        *,
        workday: WorkdayClient | None = None,
        config: IdentityResponseConfig | None = None,
        audit: AuditSink | None = None,
    ):
        self.directory = directory
        self.entra = entra_client
        self.workday = workday
        self.config = config or IdentityResponseConfig()
        self.audit = audit or AuditSink()
        # Workday training tasks created by disables, looked up again
        # at re-enable time: by incident (finding) ID and by UPN.
        self._task_by_finding: dict[str, str] = {}
        self._task_by_upn: dict[str, str] = {}

    # -- safeguards ------------------------------------------------------

    def _is_protected(self, identity: DirectoryIdentity) -> bool:
        if identity.protected:
            return True
        extra = {name.lower() for name in self.config.protected_accounts}
        handles = {identity.upn.lower()}
        if identity.sam_account_name:
            handles.add(identity.sam_account_name.lower())
        return bool(handles & extra)

    # -- audit -----------------------------------------------------------

    def _record(
        self,
        *,
        action: str,
        result: IdentityResult,
        finding: Finding | None,
        now: datetime,
        extra: dict | None = None,
    ) -> dict:
        entry = {
            "timestamp": _iso(now),
            "actor": ACTOR,
            "mode": self.config.mode,
            "action": action,
            "status": result.status,
            "channel": result.channel,
            "expires_at": _iso(result.expires_at) if result.expires_at else None,
            "detail": result.detail,
            "training_task_id": result.training_task_id,
            "identity": result.identity.summary() if result.identity else None,
            "finding": None,
        }
        if finding is not None:
            entry["finding"] = {
                "id": result.finding_id,
                "detector": finding.detector,
                "path": finding.path,
                "redacted": finding.redacted,
                "commit": finding.commit,
            }
        if extra:
            entry.update(extra)
        return self.audit.record(entry)

    # -- main flow ---------------------------------------------------------

    def respond(
        self,
        finding: Finding,
        attribution: Attribution | None = None,
        *,
        now: datetime | None = None,
    ) -> IdentityResult:
        """Run the identity response for one finding.

        Outcomes: disabled (enforce mode, directory action taken),
        pending_approval (protected account, humans must decide),
        dry_run (intent recorded, nothing touched), not_applicable
        (no identity could be resolved).
        """
        now = now or datetime.now(timezone.utc)
        incident_id = dedup_key(finding)
        identity = resolve_owner(attribution, self.directory) if attribution else None

        if identity is None:
            result = IdentityResult(
                status=STATUS_NOT_APPLICABLE,
                finding_id=incident_id,
                identity=None,
                channel=None,
                expires_at=None,
                detail="owner could not be resolved to a directory identity; "
                "ticket and page proceed without an identity action",
            )
            self._record(action="none", result=result, finding=finding, now=now)
            return result

        channel = CHANNEL_AD_GPO if identity.has_on_prem else CHANNEL_ENTRA

        if self._is_protected(identity):
            result = IdentityResult(
                status=STATUS_PENDING_APPROVAL,
                finding_id=incident_id,
                identity=identity,
                channel=channel,
                expires_at=None,
                detail="protected account: never auto-disabled; dual approval "
                "required before any disable",
            )
            self._record(
                action="disable_gated", result=result, finding=finding, now=now
            )
            return result

        expires_at = now + timedelta(hours=self.config.disable_ttl_hours)

        if self.config.mode != "enforce":
            entry = (
                build_gpo_entry(
                    identity,
                    incident_id=incident_id,
                    action="disable",
                    now=now,
                    expires_at=expires_at,
                )
                if channel == CHANNEL_AD_GPO
                else None
            )
            result = IdentityResult(
                status=STATUS_DRY_RUN,
                finding_id=incident_id,
                identity=identity,
                channel=channel,
                expires_at=expires_at,
                detail="dry-run: disable recorded as intent only; "
                "no directory action taken",
                gpo_entry=entry,
            )
            self._record(
                action="disable_intended", result=result, finding=finding, now=now
            )
            return result

        # Enforce mode.
        entry = None
        if channel == CHANNEL_AD_GPO:
            entry = build_gpo_entry(
                identity,
                incident_id=incident_id,
                action="disable",
                now=now,
                expires_at=expires_at,
            )
            if self.config.gpo_list_path:
                append_gpo_entry(self.config.gpo_list_path, entry)
            detail = (
                "disable queued on the central GPO list; the tier-0 "
                "scheduled task applies Disable-ADAccount, and Entra "
                "Connect sync carries the state to Entra ID"
                if identity.object_id
                else "disable queued on the central GPO list; the tier-0 "
                "scheduled task applies Disable-ADAccount"
            )
        else:
            if self.entra is None:
                raise ValueError(
                    "enforce mode needs an Entra client for cloud-only identities"
                )
            self.entra.set_account_enabled(identity.object_id, False)
            self.entra.revoke_sign_in_sessions(identity.object_id)
            detail = "account disabled in Entra ID and sign-in sessions revoked"
        identity.account_enabled = False
        result = IdentityResult(
            status=STATUS_DISABLED,
            finding_id=incident_id,
            identity=identity,
            channel=channel,
            expires_at=expires_at,
            detail=detail,
            gpo_entry=entry,
        )
        if self.workday is not None:
            # Restoration is earned, not timed: assign the training
            # task now so re-enable can gate on it later.
            task_id = self.workday.create_training_task(
                upn=identity.upn, title=TRAINING_TITLE
            )
            result.training_task_id = task_id
            self._task_by_finding[incident_id] = task_id
            self._task_by_upn[identity.upn.lower()] = task_id
            result.detail += (
                f"; Workday training task {task_id} assigned, "
                "re-enable is gated on its completion"
            )
        self._record(action="disable", result=result, finding=finding, now=now)
        return result

    # -- re-enable ---------------------------------------------------------

    def reenable(
        self,
        identity: DirectoryIdentity,
        *,
        finding_id: str | None = None,
        approver: str | None = None,
        override_reason: str | None = None,
        now: datetime | None = None,
    ) -> dict:
        """Restore an account disabled by this responder.

        The training gate runs first: if the disable created a Workday
        training task and it is not complete, the re-enable is blocked
        and the returned audit entry names the outstanding task. A
        security approver can override by passing `approver` (and
        ideally `override_reason`); the override is recorded in the
        audit entry. Expiry of the disable window by itself never
        restores access.

        Uses the same channel as the disable: an "enable" entry on the
        GPO list for on-prem accounts (the script runs Enable-ADAccount
        and clears the marker), a Graph call for cloud-only accounts.
        Returns the audit entry.
        """
        now = now or datetime.now(timezone.utc)
        channel = CHANNEL_AD_GPO if identity.has_on_prem else CHANNEL_ENTRA

        # The training gate.
        task_id = None
        if finding_id:
            task_id = self._task_by_finding.get(finding_id)
        if task_id is None:
            task_id = self._task_by_upn.get(identity.upn.lower())
        override: dict | None = None
        if task_id is not None and self.workday is not None:
            task_status = self.workday.task_status(task_id)
            if task_status != STATUS_COMPLETED:
                if approver:
                    override = {
                        "training_override": {
                            "by": approver,
                            "reason": override_reason or "",
                            "task_id": task_id,
                            "task_status": task_status,
                        }
                    }
                else:
                    blocked = IdentityResult(
                        status=STATUS_BLOCKED,
                        finding_id=finding_id or "manual",
                        identity=identity,
                        channel=channel,
                        expires_at=None,
                        detail=(
                            f"re-enable blocked: Workday training task "
                            f"{task_id} is not complete (status: "
                            f"{task_status}); access is restored when "
                            "the training is done or a security "
                            "approver overrides"
                        ),
                        training_task_id=task_id,
                    )
                    return self._record(
                        action="reenable_blocked",
                        result=blocked,
                        finding=None,
                        now=now,
                    )

        entry = None
        if self.config.mode == "enforce":
            if channel == CHANNEL_AD_GPO:
                entry = build_gpo_entry(
                    identity,
                    incident_id=finding_id or "manual",
                    action="enable",
                    now=now,
                    expires_at=None,
                )
                if self.config.gpo_list_path:
                    append_gpo_entry(self.config.gpo_list_path, entry)
            else:
                if self.entra is None:
                    raise ValueError(
                        "enforce mode needs an Entra client for cloud-only identities"
                    )
                self.entra.set_account_enabled(identity.object_id, True)
            identity.account_enabled = True
        detail = (
            "account re-enabled"
            if self.config.mode == "enforce"
            else "dry-run: re-enable recorded as intent only"
        )
        if override:
            detail += (
                f"; training gate overridden by {approver} "
                f"(task {task_id} still incomplete)"
            )
        elif task_id is not None:
            detail += f"; Workday training task {task_id} complete"
        result = IdentityResult(
            status="reenabled" if self.config.mode == "enforce" else STATUS_DRY_RUN,
            finding_id=finding_id or "manual",
            identity=identity,
            channel=channel,
            expires_at=None,
            detail=detail,
            gpo_entry=entry,
            training_task_id=task_id,
        )
        return self._record(
            action="reenable", result=result, finding=None, now=now, extra=override
        )


def attach_identity_response(payload: dict, result: IdentityResult) -> dict:
    """Attach an identity result to an incident payload from notify.

    A pending_approval result means a protected account is implicated
    and a human decision is on the critical path, so the page escalates
    to critical severity even when the finding came from the guardrail.
    """
    payload["identity_response"] = result.as_dict()
    if result.status == STATUS_PENDING_APPROVAL:
        payload["page"]["severity"] = "critical"
        payload["page"]["summary"] += " (protected account: approval required)"
    return payload
