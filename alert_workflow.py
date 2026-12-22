"""Alert workflow state machine shared by API/UI tests.

The SIEM owns only lightweight alert triage state.  External ticketing/SOAR may
remain the incident system of record.
"""

STATES = ("new", "acknowledged", "investigating", "resolved", "closed")
TRANSITIONS = {
    "new": {"acknowledged", "investigating", "resolved"},
    "acknowledged": {"investigating", "resolved"},
    "investigating": {"resolved"},
    "resolved": {"closed", "investigating"},
    "closed": {"investigating"},
}


def normalize(value) -> str:
    return str(value or "new").strip().lower()


class TransitionError(ValueError):
    """A status change the workflow does not allow, worded for analysts."""

    def __init__(self, current, target):
        self.current, self.target = current, target
        super().__init__(f"Alert is {current} and cannot move to {target}")

    @property
    def reason(self):
        """Short form used per alert in bulk results."""
        return f"is {self.current}; cannot move to {self.target}"


# Why an alert was resolved. Required when it enters "resolved" so outcome
# metrics (false-positive share per rule) are computable; corrected while
# resolved or closed; cleared on reopen (history keeps every value).
OUTCOMES = ("true_positive", "false_positive", "benign", "duplicate", "unknown")
DONE = frozenset({"resolved", "closed"})


class OutcomeRequired(ValueError):
    """Moving into resolved without an outcome."""

    reason = "needs an outcome to be resolved"

    def __init__(self):
        super().__init__("Choose an outcome to resolve this alert")


def normalize_outcome(value) -> str:
    outcome = str(value or "").strip().lower()
    if outcome and outcome not in OUTCOMES:
        raise ValueError(f"invalid alert outcome: {outcome}")
    return outcome


def next_outcome(current, target, requested, existing) -> str:
    """Outcome stored after a validated move from ``current`` to ``target``."""
    requested = normalize_outcome(requested)
    if target not in DONE:
        if requested:
            raise ValueError("An outcome is recorded only when an alert is resolved")
        return ""
    if current not in DONE:
        if not requested:
            raise OutcomeRequired()
        return requested
    return requested or str(existing or "")


def validate_transition(current, target) -> tuple[str, str]:
    current = normalize(current)
    target = normalize(target)
    if current not in STATES:
        current = "new"
    if target not in STATES:
        raise ValueError(f"invalid alert workflow status: {target}")
    if target != current and target not in TRANSITIONS.get(current, set()):
        raise TransitionError(current, target)
    return current, target
