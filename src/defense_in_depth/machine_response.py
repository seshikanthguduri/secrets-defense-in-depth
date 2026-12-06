"""Line 3, machine branch: response for credentials that are not people.

The identity responder (identity_response.py) handles the case where a
leaked secret belongs to a human: resolve the owner, disable the
account. A large share of leaked credentials belong to no one in the
directory at all: cloud access keys, Kubernetes service account tokens,
provider API tokens, database passwords. There is no account to
disable. There is a credential to revoke, a workload to quarantine, and
an exposure window to audit.

So a finding is classified first, by credential type, and machine
credentials come here. The response order matters:

1. Resolve. The credential fingerprint (an identifier, never the
   secret value) is looked up in a credential inventory that maps it
   to its issuer, its owner team, the workload that uses it, and its
   scope. Response without that mapping is guesswork.
2. Revoke at the issuer first. Deactivate the access key at the cloud
   IAM, delete the service account token Secret, revoke the token at
   the provider. Revocation at the issuer stops the credential
   everywhere at once, including in places the sweep has not found.
3. Quarantine the workload. The workload that legitimately used the
   credential is now holding a dead one, and may be the thing that
   leaked it. The response builds an explicit quarantine plan: scale
   to zero or apply a quarantine NetworkPolicy, and force a rollout
   restart either way, because a secret injected as an environment
   variable does not update until the pod restarts. Volume-mounted
   secrets do update in place; env-injected ones do not, and the plan
   does not rely on anyone remembering which is which.
4. Audit the exposure window. Revocation says the credential is dead
   now. It says nothing about what it did while it was alive. The
   result carries a structured follow-up action naming the audit
   source for the issuer: CloudTrail for cloud keys, the Kubernetes
   audit log for service account tokens, the provider usage log for
   API tokens, the database audit log for database passwords.

Safeguards mirror the human branch, for the same reason: an automated
response is itself an attack surface.

* Dry-run is the default. Nothing is revoked or quarantined until a
  deployment explicitly switches the responder to enforce mode.
* Production-critical workloads are never auto-quarantined, and their
  credentials are never auto-revoked either: the result is
  pending_approval and the incident pages at critical severity while
  humans decide. Revoking the only credential of a critical workload
  is an outage with extra steps.
* Every decision is written to the same audit sink style as the human
  branch: JSON lines, redacted preview only, never the secret value.
  Fingerprints recorded in the audit trail are credential
  identifiers (an access key ID, a token ID, a namespace and service
  account), not secret material.
* Restore is verified. Re-issue goes through the inventory and the
  vault, quarantine is lifted, the rollout restarts, and before any
  of that the responder checks that the OLD credential now fails.
  A restore that skips the check can quietly resurrect the leak.

This module is a reference implementation: the inventory, the issuer
clients, and the Kubernetes client are in-memory mocks behind small
interfaces. Those interfaces are the seam where real clients plug in.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Protocol

from .identity_response import (
    STATUS_DRY_RUN,
    STATUS_NOT_APPLICABLE,
    STATUS_PENDING_APPROVAL,
    AuditSink,
)
from .notify import dedup_key
from .patterns import Finding

ACTOR = "machine-response-automation"

STATUS_REVOKED = "revoked"
STATUS_BLOCKED = "blocked"  # restore refused: old credential still works
STATUS_RESTORED = "restored"

BRANCH_HUMAN = "human"
BRANCH_MACHINE = "machine"

KIND_USER_PASSWORD = "user-password"
KIND_AWS_ACCESS_KEY = "aws-access-key"
KIND_K8S_SA_TOKEN = "k8s-service-account-token"
KIND_PROVIDER_TOKEN = "provider-token"
KIND_DATABASE_PASSWORD = "database-password"
KIND_PRIVATE_KEY = "private-key"

_MACHINE_KINDS = frozenset(
    {
        KIND_AWS_ACCESS_KEY,
        KIND_K8S_SA_TOKEN,
        KIND_PROVIDER_TOKEN,
        KIND_DATABASE_PASSWORD,
        KIND_PRIVATE_KEY,
    }
)

# What a detector implies when no credential metadata says otherwise.
# A generic assignment is presumed to be a person's password until
# metadata or the inventory says it is a machine credential: the human
# branch fails safe (not_applicable) when no owner resolves, while a
# wrongful revocation takes a workload down.
_DETECTOR_KINDS = {
    "aws-access-key-id": KIND_AWS_ACCESS_KEY,
    "github-token": KIND_PROVIDER_TOKEN,
    "slack-token": KIND_PROVIDER_TOKEN,
    "private-key": KIND_PRIVATE_KEY,
    "generic-secret-assignment": KIND_USER_PASSWORD,
}

QUARANTINE_POLICY_NAME = "leak-response-quarantine"

# The audit source to sweep for each issuer family, and why.
_AUDIT_GUIDANCE = {
    "cloud-iam": (
        "cloudtrail",
        "check every use of this access key in CloudTrail between its "
        "creation (or last rotation) and the revocation time",
    ),
    "kubernetes": (
        "kubernetes-audit-log",
        "check what the service account authenticated as between the "
        "commit that leaked the token and the revocation time",
    ),
    "provider": (
        "provider-usage-log",
        "check the provider usage and audit log for every call made "
        "with this token before revocation",
    ),
    "database": (
        "database-audit-log",
        "check the database audit log for connections authenticated "
        "with this credential before revocation",
    ),
}


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Classification: human credential or machine credential
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CredentialHint:
    """What the caller knows about the credential itself, beyond the
    finding. `kind` comes from credential metadata when the scanner or
    the inventory pipeline recorded it. `fingerprint` is the credential
    identifier used for the inventory lookup: an access key ID, a token
    ID, a namespace/service-account pair. Never the secret value."""

    kind: str | None = None
    fingerprint: str | None = None


@dataclass(frozen=True)
class Classification:
    branch: str  # BRANCH_HUMAN or BRANCH_MACHINE
    kind: str
    reason: str

    def as_dict(self) -> dict:
        return {"branch": self.branch, "kind": self.kind, "reason": self.reason}


def classify_credential(
    finding: Finding, hint: CredentialHint | None = None
) -> Classification:
    """Decide which branch of Line 3 owns a finding.

    Explicit credential metadata wins over the detector default: a
    database password and a user password look identical to the
    generic-assignment detector, and only metadata tells them apart.
    """
    if hint is not None and hint.kind:
        branch = BRANCH_MACHINE if hint.kind in _MACHINE_KINDS else BRANCH_HUMAN
        return Classification(
            branch=branch,
            kind=hint.kind,
            reason=f"credential metadata classifies this as {hint.kind}",
        )
    kind = _DETECTOR_KINDS.get(finding.detector, KIND_USER_PASSWORD)
    branch = BRANCH_MACHINE if kind in _MACHINE_KINDS else BRANCH_HUMAN
    return Classification(
        branch=branch,
        kind=kind,
        reason=f"detector '{finding.detector}' implies a {kind}",
    )


# ---------------------------------------------------------------------------
# The credential inventory: fingerprint to issuer, owner, workload, scope
# ---------------------------------------------------------------------------


@dataclass
class CredentialRecord:
    """One machine credential as the inventory knows it."""

    fingerprint: str  # identifier for lookup, never the secret value
    kind: str
    issuer: str  # "aws-iam", "kubernetes", "github", "postgres", ...
    owner_team: str
    scope: str  # human-readable summary of what the credential can do
    workload: str | None = None  # Kubernetes workload name, if any
    namespace: str | None = None  # Kubernetes namespace, if any
    service_account: str | None = None  # for service account tokens
    secret_name: str | None = None  # the token Secret, for SA tokens
    replicas: int | None = None  # desired replicas, for scale restore
    secret_ref: str | None = None  # vault / External Secrets reference
    critical: bool = False  # production-critical: never auto-respond

    @property
    def issuer_family(self) -> str:
        if self.issuer.startswith("aws"):
            return "cloud-iam"
        if self.issuer == "kubernetes":
            return "kubernetes"
        if self.issuer in ("postgres", "mysql", "mongodb", "redis"):
            return "database"
        return "provider"

    @property
    def is_kubernetes_hosted(self) -> bool:
        return self.workload is not None and self.namespace is not None

    def summary(self) -> dict:
        return {
            "fingerprint": self.fingerprint,
            "kind": self.kind,
            "issuer": self.issuer,
            "owner_team": self.owner_team,
            "workload": self.workload,
            "namespace": self.namespace,
            "service_account": self.service_account,
            "scope": self.scope,
            "critical": self.critical,
        }


class CredentialInventory(Protocol):
    """Fingerprint lookups. A real deployment backs this with the
    vault, the cloud inventory, and the cluster inventory joined up."""

    def lookup(self, fingerprint: str) -> CredentialRecord | None: ...


class MockCredentialInventory:
    """In-memory inventory for the demo and the tests."""

    def __init__(self, records: list[CredentialRecord]):
        self.records = {r.fingerprint: r for r in records}
        self.lookups: list[str] = []

    def lookup(self, fingerprint: str) -> CredentialRecord | None:
        self.lookups.append(fingerprint)
        return self.records.get(fingerprint)


# ---------------------------------------------------------------------------
# Issuer clients: revoke, re-issue, and check a credential at the source
# ---------------------------------------------------------------------------


class CloudIamClient(Protocol):
    """The cloud IAM operations the responder needs (AWS-shaped)."""

    def deactivate_access_key(self, fingerprint: str) -> None: ...
    def create_access_key(self, *, owner_hint: str) -> str: ...
    def access_key_valid(self, fingerprint: str) -> bool: ...


class MockCloudIamClient:
    """Records IAM calls and tracks which access keys are active.
    Stands in for UpdateAccessKey / CreateAccessKey against AWS IAM."""

    def __init__(self, active_keys: set[str] | None = None):
        self.calls: list[tuple] = []
        self.active: set[str] = set(active_keys or ())
        self._counter = 0

    def deactivate_access_key(self, fingerprint: str) -> None:
        self.calls.append(("deactivate_access_key", fingerprint))
        self.active.discard(fingerprint)

    def create_access_key(self, *, owner_hint: str) -> str:
        self._counter += 1
        fingerprint = f"AKIA-ROTATED-{self._counter:04d}"
        self.calls.append(("create_access_key", owner_hint, fingerprint))
        self.active.add(fingerprint)
        return fingerprint

    def access_key_valid(self, fingerprint: str) -> bool:
        return fingerprint in self.active


class K8sClient(Protocol):
    """The Kubernetes operations the responder needs."""

    def delete_token_secret(self, namespace: str, name: str) -> None: ...
    def create_token_secret(self, namespace: str, service_account: str) -> str: ...
    def secret_exists(self, namespace: str, name: str) -> bool: ...
    def scale_workload(self, namespace: str, workload: str, replicas: int) -> None: ...
    def apply_quarantine_policy(self, namespace: str, workload: str) -> None: ...
    def lift_quarantine_policy(self, namespace: str, workload: str) -> None: ...
    def restart_rollout(self, namespace: str, workload: str) -> None: ...


class MockK8sClient:
    """Records cluster calls and tracks the state they imply: token
    Secrets that exist, replica counts, quarantined workloads. Stands
    in for kubectl / the Kubernetes API."""

    def __init__(self, token_secrets: set[tuple[str, str]] | None = None):
        self.calls: list[tuple] = []
        self.token_secrets: set[tuple[str, str]] = set(token_secrets or ())
        self.replicas: dict[tuple[str, str], int] = {}
        self.quarantined: set[tuple[str, str]] = set()
        self._counter = 0

    def delete_token_secret(self, namespace: str, name: str) -> None:
        self.calls.append(("delete_token_secret", namespace, name))
        self.token_secrets.discard((namespace, name))

    def create_token_secret(self, namespace: str, service_account: str) -> str:
        self._counter += 1
        name = f"{service_account}-token-rotated-{self._counter:02d}"
        self.calls.append(("create_token_secret", namespace, service_account, name))
        self.token_secrets.add((namespace, name))
        return name

    def secret_exists(self, namespace: str, name: str) -> bool:
        return (namespace, name) in self.token_secrets

    def scale_workload(self, namespace: str, workload: str, replicas: int) -> None:
        self.calls.append(("scale_workload", namespace, workload, replicas))
        self.replicas[(namespace, workload)] = replicas

    def apply_quarantine_policy(self, namespace: str, workload: str) -> None:
        self.calls.append(("apply_quarantine_policy", namespace, workload))
        self.quarantined.add((namespace, workload))

    def lift_quarantine_policy(self, namespace: str, workload: str) -> None:
        self.calls.append(("lift_quarantine_policy", namespace, workload))
        self.quarantined.discard((namespace, workload))

    def restart_rollout(self, namespace: str, workload: str) -> None:
        self.calls.append(("restart_rollout", namespace, workload))


class ProviderClient(Protocol):
    """The token operations for provider APIs (GitHub, Slack, and the
    like), and for database passwords, where revoke means the password
    is changed at the database and issue means a new one is set from
    the vault."""

    def revoke_token(self, fingerprint: str) -> None: ...
    def issue_token(self, *, account: str) -> str: ...
    def token_valid(self, fingerprint: str) -> bool: ...


class MockProviderClient:
    """Records provider calls and tracks which tokens are valid."""

    def __init__(self, valid_tokens: set[str] | None = None):
        self.calls: list[tuple] = []
        self.valid: set[str] = set(valid_tokens or ())
        self._counter = 0

    def revoke_token(self, fingerprint: str) -> None:
        self.calls.append(("revoke_token", fingerprint))
        self.valid.discard(fingerprint)

    def issue_token(self, *, account: str) -> str:
        self._counter += 1
        fingerprint = f"token-rotated-{self._counter:04d}"
        self.calls.append(("issue_token", account, fingerprint))
        self.valid.add(fingerprint)
        return fingerprint

    def token_valid(self, fingerprint: str) -> bool:
        return fingerprint in self.valid


# ---------------------------------------------------------------------------
# The quarantine plan: explicit steps, built before anything executes
# ---------------------------------------------------------------------------


@dataclass
class QuarantinePlan:
    """What quarantine means for one workload, as ordered steps.

    The plan is built and recorded even in dry-run mode, so a human
    can review exactly what enforce mode would have done.
    """

    workload: str | None
    namespace: str | None
    strategy: str  # "network-policy" or "scale-to-zero"
    steps: list[dict] = field(default_factory=list)
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "workload": self.workload,
            "namespace": self.namespace,
            "strategy": self.strategy,
            "steps": self.steps,
            "note": self.note,
        }


def build_quarantine_plan(
    record: CredentialRecord, *, strategy: str = "network-policy"
) -> QuarantinePlan:
    """Build the quarantine plan for a credential's workload.

    The rollout restart is always the last step when the workload is
    Kubernetes-hosted: a secret injected as an environment variable
    keeps its old value inside running pods until they restart, so a
    revocation without a restart leaves pods running the leaked
    credential's replacement cycle half done.
    """
    if not record.is_kubernetes_hosted:
        return QuarantinePlan(
            workload=record.workload,
            namespace=record.namespace,
            strategy=strategy,
            steps=[],
            note="workload is not Kubernetes-hosted; quarantine is "
            "revocation only, and the owning team restarts or redeploys "
            "the workload with the replacement credential",
        )
    steps: list[dict] = []
    if strategy == "scale-to-zero":
        steps.append(
            {
                "action": "scale_to_zero",
                "namespace": record.namespace,
                "workload": record.workload,
                "reason": "stop the workload entirely while the "
                "credential is replaced",
            }
        )
    else:
        steps.append(
            {
                "action": "apply_quarantine_network_policy",
                "namespace": record.namespace,
                "workload": record.workload,
                "policy": QUARANTINE_POLICY_NAME,
                "reason": "default-deny egress except DNS: the workload "
                "keeps running but cannot reach anything with the "
                "leaked credential",
            }
        )
    steps.append(
        {
            "action": "restart_rollout",
            "namespace": record.namespace,
            "workload": record.workload,
            "reason": "env-injected secrets do not update until pods "
            "restart; force the rollout so no pod keeps the revoked "
            "credential, even where the secret is volume-mounted",
        }
    )
    return QuarantinePlan(
        workload=record.workload,
        namespace=record.namespace,
        strategy=strategy,
        steps=steps,
    )


def exposure_window_action(record: CredentialRecord, *, now: datetime) -> dict:
    """The structured follow-up: audit what the credential did while
    it was exposed, in the audit source that matches its issuer."""
    source, guidance = _AUDIT_GUIDANCE[record.issuer_family]
    return {
        "action": "audit_exposure_window",
        "source": source,
        "credential_fingerprint": record.fingerprint,
        "issuer": record.issuer,
        "revoked_at": _iso(now),
        "guidance": guidance,
    }


# ---------------------------------------------------------------------------
# The responder
# ---------------------------------------------------------------------------


@dataclass
class MachineResponseConfig:
    mode: str = "dry-run"  # "dry-run" (observe only) or "enforce"
    quarantine_strategy: str = "network-policy"  # or "scale-to-zero"
    critical_fingerprints: frozenset[str] = frozenset()  # extra gating


@dataclass
class MachineResult:
    """The outcome of one machine response, attached to the incident."""

    status: str  # revoked / pending_approval / dry_run / not_applicable
    finding_id: str
    classification: Classification
    record: CredentialRecord | None
    detail: str
    quarantine_plan: QuarantinePlan | None = None
    quarantine_executed: bool = False
    follow_up_actions: list[dict] = field(default_factory=list)
    verification: dict | None = None  # set by restore

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "finding_id": self.finding_id,
            "classification": self.classification.as_dict(),
            "detail": self.detail,
            "credential": self.record.summary() if self.record else None,
            "quarantine_plan": (
                self.quarantine_plan.as_dict() if self.quarantine_plan else None
            ),
            "quarantine_executed": self.quarantine_executed,
            "follow_up_actions": self.follow_up_actions,
            "verification": self.verification,
        }


class MachineResponder:
    """Revoke a leaked machine credential and quarantine its workload,
    under the same safeguard philosophy as the identity responder."""

    def __init__(
        self,
        inventory: CredentialInventory,
        *,
        cloud_iam: CloudIamClient | None = None,
        kubernetes: K8sClient | None = None,
        provider: ProviderClient | None = None,
        config: MachineResponseConfig | None = None,
        audit: AuditSink | None = None,
    ):
        self.inventory = inventory
        self.cloud_iam = cloud_iam
        self.kubernetes = kubernetes
        self.provider = provider
        self.config = config or MachineResponseConfig()
        self.audit = audit or AuditSink()

    # -- safeguards ------------------------------------------------------

    def _is_critical(self, record: CredentialRecord) -> bool:
        return (
            record.critical
            or record.fingerprint in self.config.critical_fingerprints
        )

    # -- audit -----------------------------------------------------------

    def _record(
        self,
        *,
        action: str,
        result: MachineResult,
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
            "detail": result.detail,
            "classification": result.classification.as_dict(),
            "credential": result.record.summary() if result.record else None,
            "quarantine_executed": result.quarantine_executed,
            "follow_up_actions": result.follow_up_actions,
            "verification": result.verification,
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

    # -- issuer dispatch ---------------------------------------------------

    def _revoke(self, record: CredentialRecord) -> str:
        """Revoke the credential at its issuer. Returns a detail line."""
        family = record.issuer_family
        if family == "cloud-iam":
            if self.cloud_iam is None:
                raise ValueError("enforce mode needs a cloud IAM client")
            self.cloud_iam.deactivate_access_key(record.fingerprint)
            return "access key deactivated at the cloud IAM"
        if family == "kubernetes":
            if self.kubernetes is None:
                raise ValueError("enforce mode needs a Kubernetes client")
            if record.secret_name is None or record.namespace is None:
                raise ValueError(
                    "service account token record is missing its token Secret"
                )
            self.kubernetes.delete_token_secret(record.namespace, record.secret_name)
            return "service account token Secret deleted from the cluster"
        if self.provider is None:
            raise ValueError(
                f"enforce mode needs a provider client for issuer {record.issuer}"
            )
        self.provider.revoke_token(record.fingerprint)
        return f"token revoked at {record.issuer}"

    def _credential_valid(self, record: CredentialRecord) -> bool:
        """Ask the issuer whether the (old) credential still works."""
        family = record.issuer_family
        if family == "cloud-iam":
            if self.cloud_iam is None:
                raise ValueError("restore needs a cloud IAM client")
            return self.cloud_iam.access_key_valid(record.fingerprint)
        if family == "kubernetes":
            if self.kubernetes is None:
                raise ValueError("restore needs a Kubernetes client")
            if record.secret_name is None or record.namespace is None:
                raise ValueError(
                    "service account token record is missing its token Secret"
                )
            return self.kubernetes.secret_exists(
                record.namespace, record.secret_name
            )
        if self.provider is None:
            raise ValueError(
                f"restore needs a provider client for issuer {record.issuer}"
            )
        return self.provider.token_valid(record.fingerprint)

    def _issue_replacement(self, record: CredentialRecord) -> str:
        """Issue the replacement credential through the issuer, which
        is where the vault hands it out. Returns the new fingerprint."""
        family = record.issuer_family
        if family == "cloud-iam":
            if self.cloud_iam is None:
                raise ValueError("restore needs a cloud IAM client")
            return self.cloud_iam.create_access_key(owner_hint=record.owner_team)
        if family == "kubernetes":
            if self.kubernetes is None:
                raise ValueError("restore needs a Kubernetes client")
            if record.service_account is None or record.namespace is None:
                raise ValueError(
                    "service account token record is missing its service account"
                )
            return self.kubernetes.create_token_secret(
                record.namespace, record.service_account
            )
        if self.provider is None:
            raise ValueError(
                f"restore needs a provider client for issuer {record.issuer}"
            )
        return self.provider.issue_token(account=record.owner_team)

    # -- quarantine execution --------------------------------------------

    def _execute_plan(self, plan: QuarantinePlan) -> None:
        if not plan.steps:
            return
        if self.kubernetes is None:
            raise ValueError(
                "enforce mode needs a Kubernetes client to quarantine "
                f"workload {plan.workload}"
            )
        for step in plan.steps:
            if step["action"] == "apply_quarantine_network_policy":
                self.kubernetes.apply_quarantine_policy(
                    step["namespace"], step["workload"]
                )
            elif step["action"] == "scale_to_zero":
                self.kubernetes.scale_workload(
                    step["namespace"], step["workload"], 0
                )
            elif step["action"] == "restart_rollout":
                self.kubernetes.restart_rollout(
                    step["namespace"], step["workload"]
                )

    def _lift_quarantine(self, result: MachineResult) -> None:
        plan = result.quarantine_plan
        if plan is None or not plan.steps or not result.quarantine_executed:
            return
        if self.kubernetes is None:
            raise ValueError("restore needs a Kubernetes client")
        record = result.record
        for step in plan.steps:
            if step["action"] == "apply_quarantine_network_policy":
                self.kubernetes.lift_quarantine_policy(
                    step["namespace"], step["workload"]
                )
            elif step["action"] == "scale_to_zero":
                replicas = record.replicas if record and record.replicas else 1
                self.kubernetes.scale_workload(
                    step["namespace"], step["workload"], replicas
                )
        # The replacement credential only reaches env-injected pods on
        # a restart, so restoring always ends with a fresh rollout.
        self.kubernetes.restart_rollout(plan.namespace, plan.workload)

    # -- main flow ---------------------------------------------------------

    def respond(
        self,
        finding: Finding,
        hint: CredentialHint | None = None,
        *,
        now: datetime | None = None,
    ) -> MachineResult:
        """Run the machine response for one finding.

        Outcomes: revoked (enforce mode, issuer and quarantine actions
        taken), pending_approval (production-critical workload, humans
        must decide), dry_run (intent and plan recorded, nothing
        touched), not_applicable (human credential, unknown credential,
        or no fingerprint to look up).
        """
        now = now or datetime.now(timezone.utc)
        incident_id = dedup_key(finding)
        classification = classify_credential(finding, hint)

        if classification.branch != BRANCH_MACHINE:
            result = MachineResult(
                status=STATUS_NOT_APPLICABLE,
                finding_id=incident_id,
                classification=classification,
                record=None,
                detail="classified as a human credential; the identity "
                "responder owns this finding",
            )
            self._record(action="none", result=result, finding=finding, now=now)
            return result

        fingerprint = hint.fingerprint if hint else None
        if not fingerprint:
            result = MachineResult(
                status=STATUS_NOT_APPLICABLE,
                finding_id=incident_id,
                classification=classification,
                record=None,
                detail="no credential fingerprint supplied; the inventory "
                "lookup is impossible and revocation stays manual on the "
                "ticket",
            )
            self._record(action="none", result=result, finding=finding, now=now)
            return result

        record = self.inventory.lookup(fingerprint)
        if record is None:
            result = MachineResult(
                status=STATUS_NOT_APPLICABLE,
                finding_id=incident_id,
                classification=classification,
                record=None,
                detail=f"credential {fingerprint} is not in the inventory; "
                "ticket and page proceed, revocation is manual until the "
                "inventory knows this credential",
            )
            self._record(action="none", result=result, finding=finding, now=now)
            return result

        plan = build_quarantine_plan(
            record, strategy=self.config.quarantine_strategy
        )
        follow_ups = [exposure_window_action(record, now=now)]

        if self._is_critical(record):
            result = MachineResult(
                status=STATUS_PENDING_APPROVAL,
                finding_id=incident_id,
                classification=classification,
                record=record,
                detail="production-critical workload: credential is never "
                "auto-revoked and the workload is never auto-quarantined; "
                "dual approval required before either happens",
                quarantine_plan=plan,
                follow_up_actions=follow_ups,
            )
            self._record(
                action="revoke_gated", result=result, finding=finding, now=now
            )
            return result

        if self.config.mode != "enforce":
            result = MachineResult(
                status=STATUS_DRY_RUN,
                finding_id=incident_id,
                classification=classification,
                record=record,
                detail="dry-run: revocation and quarantine recorded as "
                "intent only; no issuer or cluster action taken",
                quarantine_plan=plan,
                follow_up_actions=follow_ups,
            )
            self._record(
                action="revoke_intended", result=result, finding=finding, now=now
            )
            return result

        # Enforce mode: revoke at the issuer first, then quarantine.
        revoke_detail = self._revoke(record)
        self._execute_plan(plan)
        result = MachineResult(
            status=STATUS_REVOKED,
            finding_id=incident_id,
            classification=classification,
            record=record,
            detail=f"{revoke_detail}; quarantine plan executed"
            if plan.steps
            else f"{revoke_detail}; no Kubernetes quarantine applies",
            quarantine_plan=plan,
            quarantine_executed=bool(plan.steps),
            follow_up_actions=follow_ups,
        )
        self._record(action="revoke", result=result, finding=finding, now=now)
        return result

    # -- restore -----------------------------------------------------------

    def restore(
        self,
        result: MachineResult,
        *,
        now: datetime | None = None,
    ) -> dict:
        """Restore service after a revocation, in the safe order.

        Verification runs first: the old credential must fail at the
        issuer before anything is restored. If it still works, the
        restore is blocked and the audit entry says so; lifting a
        quarantine while the leaked credential is live again would
        undo the response. Only then is the replacement issued (via
        the inventory record's issuer, which is where the vault hands
        credentials out), the quarantine lifted, and the rollout
        restarted so pods pick the new credential up. Returns the
        audit entry.
        """
        now = now or datetime.now(timezone.utc)
        record = result.record
        if record is None:
            raise ValueError("nothing to restore: the result has no credential")

        if self.config.mode != "enforce":
            dry = MachineResult(
                status=STATUS_DRY_RUN,
                finding_id=result.finding_id,
                classification=result.classification,
                record=record,
                detail="dry-run: restore recorded as intent only",
                quarantine_plan=result.quarantine_plan,
                follow_up_actions=result.follow_up_actions,
            )
            return self._record(
                action="restore_intended", result=dry, finding=None, now=now
            )

        still_valid = self._credential_valid(record)
        verification = {
            "old_credential_fingerprint": record.fingerprint,
            "old_credential_valid": still_valid,
            "checked_at": _iso(now),
        }
        if still_valid:
            blocked = MachineResult(
                status=STATUS_BLOCKED,
                finding_id=result.finding_id,
                classification=result.classification,
                record=record,
                detail="restore blocked: the old credential still works "
                "at the issuer; revocation has not taken effect, so the "
                "quarantine stays in place",
                quarantine_plan=result.quarantine_plan,
                quarantine_executed=result.quarantine_executed,
                follow_up_actions=result.follow_up_actions,
                verification=verification,
            )
            return self._record(
                action="restore_blocked", result=blocked, finding=None, now=now
            )

        new_fingerprint = self._issue_replacement(record)
        self._lift_quarantine(result)
        restored = MachineResult(
            status=STATUS_RESTORED,
            finding_id=result.finding_id,
            classification=result.classification,
            record=record,
            detail="old credential verified dead at the issuer; "
            "replacement issued and quarantine lifted"
            if result.quarantine_executed
            else "old credential verified dead at the issuer; "
            "replacement issued",
            quarantine_plan=result.quarantine_plan,
            follow_up_actions=result.follow_up_actions,
            verification={**verification, "new_credential_fingerprint": new_fingerprint},
        )
        return self._record(
            action="restore", result=restored, finding=None, now=now
        )


def attach_machine_response(payload: dict, result: MachineResult) -> dict:
    """Attach a machine result to an incident payload from notify.

    A pending_approval result means a production-critical workload is
    implicated and a human decision is on the critical path, so the
    page escalates to critical severity, mirroring the identity
    branch's protected-account behavior.
    """
    payload["machine_response"] = result.as_dict()
    if result.status == STATUS_PENDING_APPROVAL:
        payload["page"]["severity"] = "critical"
        payload["page"]["summary"] += (
            " (production-critical workload: approval required)"
        )
    return payload
