"""The incident response workflow (PATCH /incidents/{id}).

    new ──confirm──▶ investigating ──(mitigation + response note)──▶ contained ──(conclusion)──▶ closed
     └───────── dismiss (reason) ──────────▶ dismissed

Each step needs the one before it:
  * confirm         new -> investigating (or the older "confirmed" stage); always allowed
  * dismiss         any open stage -> dismissed; needs a reason (a false positive and why)
  * contain         confirmed/investigating -> contained; needs at least one mitigation (recommended or custom)
                    and a note describing what was done
  * close           contained -> closed; needs a conclusion, and starts the final report (app.reports)
  * reopen          closed/contained -> investigating, dismissed -> new
Anything else (for example new -> closed) is a correction: allowed only with correction=true and a reason, and the
activity log marks it as one. The rules are enforced here, not only in the console, so the API cannot skip them.
"""
from __future__ import annotations

OPEN = ("new", "confirmed", "investigating")
DISMISS_REASONS = ("Known benign activity", "Authorized test", "Duplicate", "Other")

# (from, to) pairs that are a normal step of the workflow
_STEPS = {
    ("new", "confirmed"), ("new", "investigating"), ("confirmed", "investigating"),
    ("confirmed", "contained"), ("investigating", "contained"), ("contained", "closed"),
    ("closed", "investigating"), ("contained", "investigating"), ("dismissed", "new"),
    *((s, "dismissed") for s in OPEN),
}


class WorkflowError(Exception):
    """A status change the workflow does not allow yet; `detail` says what is missing."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.status_code, self.detail = 409, detail


def has_response_note(incident, update) -> bool:
    """A note written by the analyst while the incident was confirmed or under investigation."""
    if (update.note or "").strip():
        return True
    return any((a.get("note") or "").strip() and a.get("status") in ("confirmed", "investigating")
               and not a.get("report_id") for a in incident.activity)


def check(incident, update) -> str | None:
    """Raise WorkflowError if the update's status change is not allowed; return the kind of step (or None)."""
    target = update.status
    if target is None or target == incident.status:
        return None
    current = incident.status
    reason = (update.reason or "").strip()
    if (current, target) not in _STEPS:
        if not update.correction:
            raise WorkflowError(f"An incident that is {current} can't go straight to {target}. "
                                "Follow the workflow, or send correction=true with a reason to correct the status.")
        if not reason:
            raise WorkflowError("A status correction needs a reason")
        return "correction"
    if target == "dismissed":
        if not reason and not (update.note or "").strip():
            raise WorkflowError("Dismissing an incident needs a reason")
        return "dismiss"
    if target == "contained":
        mitigations = update.mitigations_applied if update.mitigations_applied is not None else incident.mitigations_applied
        custom = update.custom_mitigations if update.custom_mitigations is not None else incident.custom_mitigations
        if not mitigations and not custom:
            raise WorkflowError("Choose or add at least one mitigation before marking the incident contained")
        if not has_response_note(incident, update):
            raise WorkflowError("Describe what was done (add a note) before marking the incident contained")
        return "contain"
    if target == "closed":
        if not (update.conclusion or "").strip():
            raise WorkflowError("Closing an incident needs a conclusion")
        return "close"
    if current in ("closed", "contained", "dismissed"):
        return "reopen"
    return "confirm"
