"""Workday training tasks: the restoration gate for identity response.

Disabling an account stops the bleeding. It does not fix the behavior
that leaked the secret. So a disable also assigns the account owner a
short security training task in Workday (safe secrets handling), and
the account stays disabled until that training is complete. Expiry of
the disable window alone never restores access: re-enable checks the
training task first. See identity_response.py for how the gate is
enforced, and docs/identity-response.md for the full design.

This module is only the client seam. A real deployment backs it with
the Workday API (or an integration platform that talks to Workday);
the mock below records tasks in memory for the demo and the tests.
"""

from __future__ import annotations

from typing import Protocol

# The training every disabled account owner has to complete.
TRAINING_TITLE = "Safe secrets handling: keeping credentials out of source control"

STATUS_ASSIGNED = "assigned"
STATUS_IN_PROGRESS = "in_progress"
STATUS_COMPLETED = "completed"


class WorkdayClient(Protocol):
    """The two Workday operations the responder needs."""

    def create_training_task(self, *, upn: str, title: str) -> str:
        """Assign a training task to a user. Returns the Workday task ID."""
        ...

    def task_status(self, task_id: str) -> str | None:
        """Return the task status, or None if the task is unknown."""
        ...


class MockWorkdayClient:
    """In-memory Workday stand-in. Records every task it creates.

    Tests drive the lifecycle with `complete_task`, which stands in
    for the user finishing the training in Workday.
    """

    def __init__(self):
        self.tasks: dict[str, dict] = {}
        self._counter = 0

    def create_training_task(self, *, upn: str, title: str) -> str:
        self._counter += 1
        task_id = f"WD-TRAIN-{self._counter:04d}"
        self.tasks[task_id] = {
            "task_id": task_id,
            "upn": upn,
            "title": title,
            "status": STATUS_ASSIGNED,
        }
        return task_id

    def task_status(self, task_id: str) -> str | None:
        task = self.tasks.get(task_id)
        return task["status"] if task else None

    def complete_task(self, task_id: str) -> None:
        """Test helper: mark a task completed, as Workday would once
        the user finishes the training."""
        self.tasks[task_id]["status"] = STATUS_COMPLETED
