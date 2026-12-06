"""Routing: send each finding to the branch of Line 3 that owns it.

Line 3 has two branches because leaked credentials come in two
kinds. A person's credential (a password, a token tied to a directory
account) belongs to the identity responder: resolve the owner, disable
the account, gate restoration on training. A machine credential (a
cloud access key, a service account token, a provider API token, a
database password) belongs to the machine responder: revoke at the
issuer, quarantine the workload, audit the exposure window.

The router classifies the finding once (see
machine_response.classify_credential) and dispatches. Exactly one
branch runs per finding; the other branch's result stays None, so the
incident payload shows one response, not two half-responses.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .identity_response import (
    Attribution,
    IdentityResponder,
    IdentityResult,
    attach_identity_response,
)
from .machine_response import (
    BRANCH_MACHINE,
    Classification,
    CredentialHint,
    MachineResponder,
    MachineResult,
    attach_machine_response,
    classify_credential,
)
from .patterns import Finding


@dataclass
class RoutedResponse:
    """The classification plus whichever branch result it produced."""

    classification: Classification
    identity_result: IdentityResult | None = None
    machine_result: MachineResult | None = None

    @property
    def branch(self) -> str:
        return self.classification.branch

    @property
    def status(self) -> str | None:
        if self.machine_result is not None:
            return self.machine_result.status
        if self.identity_result is not None:
            return self.identity_result.status
        return None

    def as_dict(self) -> dict:
        return {
            "classification": self.classification.as_dict(),
            "identity_response": (
                self.identity_result.as_dict() if self.identity_result else None
            ),
            "machine_response": (
                self.machine_result.as_dict() if self.machine_result else None
            ),
        }


class ResponseRouter:
    """Classify a finding and run the branch that owns it."""

    def __init__(
        self,
        identity_responder: IdentityResponder,
        machine_responder: MachineResponder,
    ):
        self.identity = identity_responder
        self.machine = machine_responder

    def respond(
        self,
        finding: Finding,
        *,
        attribution: Attribution | None = None,
        hint: CredentialHint | None = None,
        now: datetime | None = None,
    ) -> RoutedResponse:
        classification = classify_credential(finding, hint)
        if classification.branch == BRANCH_MACHINE:
            result = self.machine.respond(finding, hint, now=now)
            return RoutedResponse(
                classification=classification, machine_result=result
            )
        result = self.identity.respond(finding, attribution, now=now)
        return RoutedResponse(
            classification=classification, identity_result=result
        )


def attach_routed_response(payload: dict, routed: RoutedResponse) -> dict:
    """Attach a routed response to an incident payload from notify,
    using whichever branch attach function applies."""
    if routed.machine_result is not None:
        return attach_machine_response(payload, routed.machine_result)
    if routed.identity_result is not None:
        return attach_identity_response(payload, routed.identity_result)
    return payload
