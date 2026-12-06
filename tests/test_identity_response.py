"""Line 3: identity response.

Owner resolution, the protected-account gate, dry-run vs enforce, the
two disable channels (Graph for cloud-only, the GPO list for on-prem),
the audit trail, re-enable, and the Workday training gate on
restoration. All identities and secrets are fake demo values.
"""

import json

from defense_in_depth.identity_response import (
    Attribution,
    AuditSink,
    DirectoryIdentity,
    IdentityResponder,
    IdentityResponseConfig,
    MockDirectory,
    MockEntraClient,
    append_gpo_entry,
    attach_identity_response,
    build_gpo_entry,
    resolve_owner,
)
from defense_in_depth.notify import build_incident_payload, dedup_key
from defense_in_depth.patterns import Finding
from defense_in_depth.workday import MockWorkdayClient

FAKE_AWS_KEY = "AKIAEXAMPLE123456789"

FINDING = Finding(
    detector="aws-access-key-id",
    path="config.py",
    line_number=3,
    redacted="AKIA…",
    commit="a" * 40,
)

HYBRID_USER = DirectoryIdentity(
    upn="jdoe@corp.example",
    object_id="entra-jdoe",
    sam_account_name="jdoe",
    email="jdoe@corp.example",
    display_name="Jane Doe",
)
CLOUD_USER = DirectoryIdentity(
    upn="agarcia@corp.example",
    object_id="entra-agarcia",
    email="agarcia@corp.example",
    display_name="Ana Garcia",
)
PROTECTED_ADMIN = DirectoryIdentity(
    upn="breakglass@corp.example",
    object_id="entra-breakglass",
    sam_account_name="breakglass",
    email="breakglass@corp.example",
    display_name="Break Glass Admin",
    protected=True,
)


def make_directory() -> MockDirectory:
    # Fresh copies per test: responders mutate account_enabled.
    import copy

    return MockDirectory(
        [copy.deepcopy(u) for u in (HYBRID_USER, CLOUD_USER, PROTECTED_ADMIN)]
    )


def make_responder(directory, entra, *, mode="enforce", workday=None, **config_kw):
    return IdentityResponder(
        directory,
        entra,
        workday=workday,
        config=IdentityResponseConfig(mode=mode, **config_kw),
        audit=AuditSink(),
    )


# ---------------------------------------------------------------------------
# Owner resolution
# ---------------------------------------------------------------------------


def test_owner_resolution_from_commit_author():
    directory = make_directory()
    identity = resolve_owner(
        Attribution(author_email="jdoe@corp.example"), directory
    )
    assert identity is not None
    assert identity.sam_account_name == "jdoe"


def test_credential_metadata_wins_over_commit_author():
    directory = make_directory()
    identity = resolve_owner(
        Attribution(
            credential_owner="agarcia@corp.example",
            author_email="jdoe@corp.example",
        ),
        directory,
    )
    assert identity is not None
    assert identity.upn == "agarcia@corp.example"


def test_repo_owner_is_the_last_resort():
    directory = make_directory()
    identity = resolve_owner(Attribution(repo_owner="jdoe"), directory)
    assert identity is not None
    assert identity.upn == "jdoe@corp.example"


def test_unresolved_owner_is_not_applicable():
    responder = make_responder(make_directory(), MockEntraClient())
    result = responder.respond(
        FINDING, Attribution(author_email="ghost@corp.example")
    )
    assert result.status == "not_applicable"
    assert responder.audit.entries[-1]["action"] == "none"


# ---------------------------------------------------------------------------
# Safeguards: protected accounts and dry-run
# ---------------------------------------------------------------------------


def test_protected_account_is_gated_and_never_disabled():
    directory = make_directory()
    entra = MockEntraClient()
    responder = make_responder(directory, entra)
    result = responder.respond(
        FINDING, Attribution(credential_owner="breakglass")
    )
    assert result.status == "pending_approval"
    admin = directory.find_by_sam("breakglass")
    assert admin.account_enabled is True
    assert entra.calls == []
    assert responder.audit.entries[-1]["action"] == "disable_gated"


def test_protected_account_escalates_the_page():
    responder = make_responder(make_directory(), MockEntraClient())
    result = responder.respond(
        FINDING, Attribution(credential_owner="breakglass")
    )
    payload = build_incident_payload(FINDING, source="guardrail")
    assert payload["page"]["severity"] == "warning"
    attach_identity_response(payload, result)
    assert payload["page"]["severity"] == "critical"
    assert payload["identity_response"]["status"] == "pending_approval"


def test_dry_run_records_intent_without_touching_anything(tmp_path):
    directory = make_directory()
    entra = MockEntraClient()
    list_path = tmp_path / "disabled-identities.json"
    responder = make_responder(
        directory, entra, mode="dry-run", gpo_list_path=list_path
    )
    result = responder.respond(
        FINDING, Attribution(author_email="jdoe@corp.example")
    )
    assert result.status == "dry_run"
    assert result.gpo_entry is not None  # the intent is fully formed
    assert not list_path.exists()  # but nothing was written
    assert entra.calls == []
    assert directory.find_by_sam("jdoe").account_enabled is True
    assert responder.audit.entries[-1]["action"] == "disable_intended"


# ---------------------------------------------------------------------------
# Enforce mode: the two disable channels
# ---------------------------------------------------------------------------


def test_enforce_disables_cloud_only_user_via_graph():
    directory = make_directory()
    entra = MockEntraClient()
    responder = make_responder(directory, entra)
    result = responder.respond(
        FINDING, Attribution(author_email="agarcia@corp.example")
    )
    assert result.status == "disabled"
    assert result.channel == "entra-graph"
    assert ("PATCH", "/users/entra-agarcia", {"accountEnabled": False}) in entra.calls
    assert ("POST", "/users/entra-agarcia/revokeSignInSessions", None) in entra.calls
    assert directory.find_by_upn("agarcia@corp.example").account_enabled is False
    assert responder.audit.entries[-1]["action"] == "disable"


def test_enforce_hybrid_user_goes_on_the_gpo_list(tmp_path):
    directory = make_directory()
    entra = MockEntraClient()
    list_path = tmp_path / "disabled-identities.json"
    responder = make_responder(
        directory, entra, gpo_list_path=list_path
    )
    result = responder.respond(
        FINDING, Attribution(author_email="jdoe@corp.example")
    )
    assert result.status == "disabled"
    assert result.channel == "ad-gpo"
    assert entra.calls == []  # hybrid disable is AD first; sync carries it up
    entries = json.loads(list_path.read_text())
    assert len(entries) == 1
    entry = entries[0]
    assert entry["action"] == "disable"
    assert entry["samAccountName"] == "jdoe"
    assert entry["incidentId"] == dedup_key(FINDING)
    assert entry["markerValue"].startswith("DIDSWEEP|")
    assert entry["expiresAt"] is not None


def test_gpo_entry_round_trip(tmp_path):
    from datetime import datetime, timedelta, timezone

    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    entry = build_gpo_entry(
        HYBRID_USER,
        incident_id="incident-1",
        action="disable",
        now=now,
        expires_at=now + timedelta(hours=24),
    )
    path = tmp_path / "list.json"
    append_gpo_entry(path, entry)
    written = json.loads(path.read_text())
    assert written[0]["markerValue"] == "DIDSWEEP|incident-1|2026-01-02T00:00:00+00:00"


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


def test_audit_entries_cover_each_path_and_never_leak(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    directory = make_directory()
    entra = MockEntraClient()
    audit = AuditSink(audit_path)
    responder = IdentityResponder(
        directory,
        entra,
        config=IdentityResponseConfig(mode="enforce"),
        audit=audit,
    )
    responder.respond(FINDING, Attribution(author_email="agarcia@corp.example"))
    responder.respond(FINDING, Attribution(credential_owner="breakglass"))
    responder.respond(FINDING, Attribution(author_email="ghost@corp.example"))

    actions = [e["action"] for e in audit.entries]
    assert actions == ["disable", "disable_gated", "none"]
    lines = audit_path.read_text().strip().splitlines()
    assert len(lines) == 3
    for line in lines:
        parsed = json.loads(line)
        assert parsed["actor"] == "identity-response-automation"
        assert FAKE_AWS_KEY not in line
    assert audit.entries[0]["finding"]["redacted"] == "AKIA…"


# ---------------------------------------------------------------------------
# Re-enable (no Workday client wired: no training gate)
# ---------------------------------------------------------------------------


def test_reenable_restores_state():
    directory = make_directory()
    entra = MockEntraClient()
    responder = make_responder(directory, entra)
    result = responder.respond(
        FINDING, Attribution(author_email="agarcia@corp.example")
    )
    user = directory.find_by_upn("agarcia@corp.example")
    assert user.account_enabled is False

    entry = responder.reenable(user, finding_id=result.finding_id)
    assert entry["status"] == "reenabled"
    assert entry["action"] == "reenable"
    assert user.account_enabled is True
    assert entra.enabled_state["entra-agarcia"] is True


# ---------------------------------------------------------------------------
# The Workday training gate
# ---------------------------------------------------------------------------


def test_disable_assigns_training_task_and_records_its_id():
    directory = make_directory()
    workday = MockWorkdayClient()
    responder = make_responder(directory, MockEntraClient(), workday=workday)
    result = responder.respond(
        FINDING, Attribution(author_email="agarcia@corp.example")
    )
    assert result.status == "disabled"
    task_id = result.training_task_id
    assert task_id is not None
    assert workday.tasks[task_id]["upn"] == "agarcia@corp.example"
    assert workday.task_status(task_id) == "assigned"
    # Recorded in the audit entry and in the incident payload.
    assert responder.audit.entries[-1]["training_task_id"] == task_id
    payload = attach_identity_response(
        build_incident_payload(FINDING, source="history-sweep"), result
    )
    assert payload["identity_response"]["training_task_id"] == task_id


def test_reenable_blocked_while_training_incomplete():
    directory = make_directory()
    entra = MockEntraClient()
    workday = MockWorkdayClient()
    responder = make_responder(directory, entra, workday=workday)
    result = responder.respond(
        FINDING, Attribution(author_email="agarcia@corp.example")
    )
    user = directory.find_by_upn("agarcia@corp.example")

    entry = responder.reenable(user, finding_id=result.finding_id)
    assert entry["status"] == "blocked"
    assert entry["action"] == "reenable_blocked"
    assert result.training_task_id in entry["detail"]
    assert user.account_enabled is False
    assert entra.enabled_state["entra-agarcia"] is False


def test_reenable_succeeds_after_training_completes():
    directory = make_directory()
    workday = MockWorkdayClient()
    responder = make_responder(directory, MockEntraClient(), workday=workday)
    result = responder.respond(
        FINDING, Attribution(author_email="agarcia@corp.example")
    )
    user = directory.find_by_upn("agarcia@corp.example")

    workday.complete_task(result.training_task_id)
    entry = responder.reenable(user, finding_id=result.finding_id)
    assert entry["status"] == "reenabled"
    assert user.account_enabled is True


def test_reenable_override_is_audited():
    directory = make_directory()
    workday = MockWorkdayClient()
    responder = make_responder(directory, MockEntraClient(), workday=workday)
    result = responder.respond(
        FINDING, Attribution(author_email="agarcia@corp.example")
    )
    user = directory.find_by_upn("agarcia@corp.example")

    entry = responder.reenable(
        user,
        finding_id=result.finding_id,
        approver="sec-lead@corp.example",
        override_reason="production incident needs the account",
    )
    assert entry["status"] == "reenabled"
    assert user.account_enabled is True
    override = entry["training_override"]
    assert override["by"] == "sec-lead@corp.example"
    assert override["reason"] == "production incident needs the account"
    assert override["task_id"] == result.training_task_id
    assert override["task_status"] == "assigned"


def test_training_gate_also_guards_the_gpo_channel(tmp_path):
    directory = make_directory()
    workday = MockWorkdayClient()
    list_path = tmp_path / "disabled-identities.json"
    responder = make_responder(
        directory, MockEntraClient(), workday=workday, gpo_list_path=list_path
    )
    result = responder.respond(
        FINDING, Attribution(author_email="jdoe@corp.example")
    )
    user = directory.find_by_sam("jdoe")

    blocked = responder.reenable(user, finding_id=result.finding_id)
    assert blocked["status"] == "blocked"
    actions = [e["action"] for e in json.loads(list_path.read_text())]
    assert actions == ["disable"]  # no enable entry was queued

    workday.complete_task(result.training_task_id)
    entry = responder.reenable(user, finding_id=result.finding_id)
    assert entry["status"] == "reenabled"
    actions = [e["action"] for e in json.loads(list_path.read_text())]
    assert actions == ["disable", "enable"]
