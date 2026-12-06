"""Line 3, machine branch: classification, inventory resolution,
revocation at the issuer, workload quarantine, the critical-workload
gate, dry-run, restore with old-credential verification, and routing
between the human and machine branches. All credentials are fake
demo values.
"""

import copy
import json

from defense_in_depth.identity_response import (
    Attribution,
    AuditSink,
    DirectoryIdentity,
    IdentityResponder,
    IdentityResponseConfig,
    MockDirectory,
    MockEntraClient,
)
from defense_in_depth.machine_response import (
    KIND_AWS_ACCESS_KEY,
    KIND_DATABASE_PASSWORD,
    KIND_K8S_SA_TOKEN,
    KIND_PROVIDER_TOKEN,
    KIND_USER_PASSWORD,
    CredentialHint,
    CredentialRecord,
    MachineResponder,
    MachineResponseConfig,
    MockCloudIamClient,
    MockCredentialInventory,
    MockK8sClient,
    MockProviderClient,
    attach_machine_response,
    build_quarantine_plan,
    classify_credential,
)
from defense_in_depth.notify import build_incident_payload
from defense_in_depth.patterns import Finding
from defense_in_depth.response_router import ResponseRouter, attach_routed_response

FAKE_AWS_KEY = "AKIAEXAMPLE123456789"
FAKE_CRITICAL_KEY = "AKIAEXAMPLE987654321"

AWS_FINDING = Finding(
    detector="aws-access-key-id",
    path="app/config.py",
    line_number=7,
    redacted="AKIA…",
    commit="b" * 40,
)
AWS_HINT = CredentialHint(fingerprint=FAKE_AWS_KEY)

SA_FINDING = Finding(
    detector="generic-secret-assignment",
    path="deploy/token.txt",
    line_number=1,
    redacted="eyJh…",
    commit="c" * 40,
)
SA_HINT = CredentialHint(
    kind=KIND_K8S_SA_TOKEN, fingerprint="payments/api-runner"
)

PROVIDER_FINDING = Finding(
    detector="github-token",
    path="ci/publish.sh",
    line_number=12,
    redacted="ghp_…",
    commit="d" * 40,
)
PROVIDER_HINT = CredentialHint(fingerprint="github-token-0042")

HUMAN_FINDING = Finding(
    detector="generic-secret-assignment",
    path="notes.txt",
    line_number=2,
    redacted="hunt…",
    commit="e" * 40,
)

AWS_RECORD = CredentialRecord(
    fingerprint=FAKE_AWS_KEY,
    kind=KIND_AWS_ACCESS_KEY,
    issuer="aws-iam",
    owner_team="platform",
    scope="s3:GetObject on the billing exports bucket",
    workload="billing-worker",
    namespace="billing",
    replicas=2,
    secret_ref="vault:aws/billing-worker",
)
CRITICAL_RECORD = CredentialRecord(
    fingerprint=FAKE_CRITICAL_KEY,
    kind=KIND_AWS_ACCESS_KEY,
    issuer="aws-iam",
    owner_team="payments",
    scope="payment processing credentials for the primary account",
    workload="payments-api",
    namespace="payments",
    replicas=4,
    critical=True,
)
SA_RECORD = CredentialRecord(
    fingerprint="payments/api-runner",
    kind=KIND_K8S_SA_TOKEN,
    issuer="kubernetes",
    owner_team="payments",
    scope="deploys to the payments namespace",
    workload="checkout-api",
    namespace="payments",
    service_account="api-runner",
    secret_name="api-runner-token-x7f9a",
    replicas=3,
)
PROVIDER_RECORD = CredentialRecord(
    fingerprint="github-token-0042",
    kind=KIND_PROVIDER_TOKEN,
    issuer="github",
    owner_team="developer-experience",
    scope="contents read/write on the docs repositories",
)


def make_inventory() -> MockCredentialInventory:
    return MockCredentialInventory(
        [
            copy.deepcopy(r)
            for r in (AWS_RECORD, CRITICAL_RECORD, SA_RECORD, PROVIDER_RECORD)
        ]
    )


def make_machine_responder(*, mode="enforce", **config_kw):
    iam = MockCloudIamClient(active_keys={FAKE_AWS_KEY, FAKE_CRITICAL_KEY})
    k8s = MockK8sClient(token_secrets={("payments", "api-runner-token-x7f9a")})
    provider = MockProviderClient(valid_tokens={"github-token-0042"})
    responder = MachineResponder(
        make_inventory(),
        cloud_iam=iam,
        kubernetes=k8s,
        provider=provider,
        config=MachineResponseConfig(mode=mode, **config_kw),
        audit=AuditSink(),
    )
    return responder, iam, k8s, provider


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


def test_classification_human_password_by_detector_default():
    result = classify_credential(HUMAN_FINDING)
    assert result.branch == "human"
    assert result.kind == KIND_USER_PASSWORD


def test_classification_aws_key_by_detector():
    result = classify_credential(AWS_FINDING)
    assert result.branch == "machine"
    assert result.kind == KIND_AWS_ACCESS_KEY


def test_classification_sa_token_by_hint():
    result = classify_credential(SA_FINDING, SA_HINT)
    assert result.branch == "machine"
    assert result.kind == KIND_K8S_SA_TOKEN


def test_classification_provider_key_by_detector():
    result = classify_credential(PROVIDER_FINDING)
    assert result.branch == "machine"
    assert result.kind == KIND_PROVIDER_TOKEN


def test_classification_database_password_by_hint_overrides_detector():
    # A database password and a user password look identical to the
    # generic detector; the hint is what separates them.
    result = classify_credential(
        HUMAN_FINDING, CredentialHint(kind=KIND_DATABASE_PASSWORD)
    )
    assert result.branch == "machine"
    assert result.kind == KIND_DATABASE_PASSWORD


# ---------------------------------------------------------------------------
# Revocation at the issuer, then quarantine
# ---------------------------------------------------------------------------


def test_revoke_aws_key_deactivates_and_quarantines():
    responder, iam, k8s, _provider = make_machine_responder()
    result = responder.respond(AWS_FINDING, AWS_HINT)
    assert result.status == "revoked"
    assert ("deactivate_access_key", FAKE_AWS_KEY) in iam.calls
    assert iam.access_key_valid(FAKE_AWS_KEY) is False
    assert ("apply_quarantine_policy", "billing", "billing-worker") in k8s.calls
    assert ("restart_rollout", "billing", "billing-worker") in k8s.calls
    assert result.quarantine_executed is True
    follow_up = result.follow_up_actions[0]
    assert follow_up["action"] == "audit_exposure_window"
    assert follow_up["source"] == "cloudtrail"
    assert responder.audit.entries[-1]["action"] == "revoke"


def test_revoke_sa_token_deletes_the_secret():
    responder, _iam, k8s, _provider = make_machine_responder()
    result = responder.respond(SA_FINDING, SA_HINT)
    assert result.status == "revoked"
    assert (
        "delete_token_secret",
        "payments",
        "api-runner-token-x7f9a",
    ) in k8s.calls
    assert k8s.secret_exists("payments", "api-runner-token-x7f9a") is False
    assert result.follow_up_actions[0]["source"] == "kubernetes-audit-log"


def test_revoke_provider_token_without_a_kubernetes_workload():
    responder, _iam, k8s, provider = make_machine_responder()
    result = responder.respond(PROVIDER_FINDING, PROVIDER_HINT)
    assert result.status == "revoked"
    assert ("revoke_token", "github-token-0042") in provider.calls
    assert provider.token_valid("github-token-0042") is False
    assert result.quarantine_plan.steps == []
    assert result.quarantine_executed is False
    assert k8s.calls == []
    assert result.follow_up_actions[0]["source"] == "provider-usage-log"


def test_quarantine_plan_always_ends_with_a_rollout_restart():
    plan = build_quarantine_plan(AWS_RECORD)
    actions = [step["action"] for step in plan.steps]
    assert actions == ["apply_quarantine_network_policy", "restart_rollout"]
    assert "environment" in plan.steps[-1]["reason"] or (
        "env-injected" in plan.steps[-1]["reason"]
    )


# ---------------------------------------------------------------------------
# Safeguards: critical workloads, dry-run, unknown credentials
# ---------------------------------------------------------------------------


def test_critical_workload_is_gated_with_no_actions_executed():
    responder, iam, k8s, provider = make_machine_responder()
    result = responder.respond(
        AWS_FINDING, CredentialHint(fingerprint=FAKE_CRITICAL_KEY)
    )
    assert result.status == "pending_approval"
    assert iam.calls == []
    assert k8s.calls == []
    assert provider.calls == []
    assert iam.access_key_valid(FAKE_CRITICAL_KEY) is True
    assert result.quarantine_executed is False
    assert responder.audit.entries[-1]["action"] == "revoke_gated"


def test_critical_workload_escalates_the_page():
    responder, *_ = make_machine_responder()
    result = responder.respond(
        AWS_FINDING, CredentialHint(fingerprint=FAKE_CRITICAL_KEY)
    )
    payload = build_incident_payload(AWS_FINDING, source="guardrail")
    assert payload["page"]["severity"] == "warning"
    attach_machine_response(payload, result)
    assert payload["page"]["severity"] == "critical"
    assert payload["machine_response"]["status"] == "pending_approval"


def test_dry_run_records_the_plan_and_touches_nothing():
    responder, iam, k8s, provider = make_machine_responder(mode="dry-run")
    result = responder.respond(AWS_FINDING, AWS_HINT)
    assert result.status == "dry_run"
    assert result.quarantine_plan is not None
    assert len(result.quarantine_plan.steps) == 2  # the plan is fully formed
    assert result.quarantine_executed is False
    assert iam.calls == []
    assert k8s.calls == []
    assert provider.calls == []
    assert iam.access_key_valid(FAKE_AWS_KEY) is True
    assert responder.audit.entries[-1]["action"] == "revoke_intended"


def test_unknown_credential_is_not_applicable():
    responder, iam, k8s, _provider = make_machine_responder()
    result = responder.respond(
        AWS_FINDING, CredentialHint(fingerprint="AKIAUNKNOWN000000000")
    )
    assert result.status == "not_applicable"
    assert iam.calls == []
    assert k8s.calls == []


def test_human_finding_is_not_the_machine_branchs_business():
    responder, *_ = make_machine_responder()
    result = responder.respond(HUMAN_FINDING)
    assert result.status == "not_applicable"
    assert "identity responder" in result.detail


# ---------------------------------------------------------------------------
# Restore: verify the old credential is dead before lifting quarantine
# ---------------------------------------------------------------------------


def test_restore_verifies_reissues_and_lifts_quarantine():
    responder, iam, k8s, _provider = make_machine_responder()
    result = responder.respond(AWS_FINDING, AWS_HINT)

    entry = responder.restore(result)
    assert entry["action"] == "restore"
    assert entry["status"] == "restored"
    verification = entry["verification"]
    assert verification["old_credential_valid"] is False
    new_fingerprint = verification["new_credential_fingerprint"]
    assert new_fingerprint != FAKE_AWS_KEY
    assert iam.access_key_valid(new_fingerprint) is True
    assert ("lift_quarantine_policy", "billing", "billing-worker") in k8s.calls
    assert ("billing", "billing-worker") not in k8s.quarantined


def test_restore_blocked_while_old_credential_still_works():
    responder, iam, k8s, _provider = make_machine_responder()
    result = responder.respond(AWS_FINDING, AWS_HINT)
    # The revocation did not stick: the key is active again (someone
    # re-enabled it, or the deactivation never propagated).
    iam.active.add(FAKE_AWS_KEY)

    entry = responder.restore(result)
    assert entry["action"] == "restore_blocked"
    assert entry["status"] == "blocked"
    assert entry["verification"]["old_credential_valid"] is True
    # Quarantine stays exactly where it was.
    assert ("lift_quarantine_policy", "billing", "billing-worker") not in k8s.calls
    assert ("billing", "billing-worker") in k8s.quarantined


def test_scale_to_zero_strategy_scales_down_and_back_up():
    responder, _iam, k8s, _provider = make_machine_responder(
        quarantine_strategy="scale-to-zero"
    )
    result = responder.respond(SA_FINDING, SA_HINT)
    assert result.status == "revoked"
    assert ("scale_workload", "payments", "checkout-api", 0) in k8s.calls

    entry = responder.restore(result)
    assert entry["status"] == "restored"
    assert ("scale_workload", "payments", "checkout-api", 3) in k8s.calls


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


def test_audit_entries_written_for_each_path_and_never_leak(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    iam = MockCloudIamClient(active_keys={FAKE_AWS_KEY, FAKE_CRITICAL_KEY})
    responder = MachineResponder(
        make_inventory(),
        cloud_iam=iam,
        kubernetes=MockK8sClient(),
        provider=MockProviderClient(),
        config=MachineResponseConfig(mode="enforce"),
        audit=AuditSink(audit_path),
    )
    responder.respond(AWS_FINDING, AWS_HINT)
    responder.respond(AWS_FINDING, CredentialHint(fingerprint=FAKE_CRITICAL_KEY))
    responder.respond(AWS_FINDING, CredentialHint(fingerprint="AKIAUNKNOWN000000000"))

    actions = [e["action"] for e in responder.audit.entries]
    assert actions == ["revoke", "revoke_gated", "none"]
    lines = audit_path.read_text().strip().splitlines()
    assert len(lines) == 3
    for line in lines:
        parsed = json.loads(line)
        assert parsed["actor"] == "machine-response-automation"
        assert parsed["finding"]["redacted"] == "AKIA…"
    assert responder.audit.entries[0]["credential"]["fingerprint"] == FAKE_AWS_KEY


# ---------------------------------------------------------------------------
# Routing between the branches
# ---------------------------------------------------------------------------


def make_router():
    directory = MockDirectory(
        [
            DirectoryIdentity(
                upn="jdoe@corp.example",
                object_id="entra-jdoe",
                sam_account_name="jdoe",
                email="jdoe@corp.example",
                display_name="Jane Doe",
            )
        ]
    )
    identity = IdentityResponder(
        directory,
        MockEntraClient(),
        config=IdentityResponseConfig(mode="enforce"),
        audit=AuditSink(),
    )
    machine, *_ = make_machine_responder()
    return ResponseRouter(identity, machine)


def test_router_sends_machine_findings_to_the_machine_branch():
    router = make_router()
    routed = router.respond(AWS_FINDING, hint=AWS_HINT)
    assert routed.branch == "machine"
    assert routed.machine_result is not None
    assert routed.machine_result.status == "revoked"
    assert routed.identity_result is None


def test_router_sends_human_findings_to_the_identity_branch():
    router = make_router()
    routed = router.respond(
        HUMAN_FINDING, attribution=Attribution(author_email="jdoe@corp.example")
    )
    assert routed.branch == "human"
    assert routed.identity_result is not None
    assert routed.identity_result.status == "disabled"
    assert routed.machine_result is None


def test_attach_routed_response_uses_the_active_branch():
    router = make_router()
    routed = router.respond(AWS_FINDING, hint=AWS_HINT)
    payload = build_incident_payload(AWS_FINDING, source="history-sweep")
    attach_routed_response(payload, routed)
    assert payload["machine_response"]["status"] == "revoked"
    assert "identity_response" not in payload
