"""
GSOL Principal Authorization
==============================
Principal-aware skill authorization extending
the Organizational Principal Hierarchy (OPH) model.
"""
from gsol.policy_engine import Principal


DEFAULT_PRINCIPALS = {
    "admin": Principal("admin-001", "admin", "engineering", 5),
    "developer": Principal("dev-001", "developer", "engineering", 3),
    "analyst": Principal("analyst-001", "analyst", "finance", 2),
    "viewer": Principal("viewer-001", "viewer", "marketing", 1),
}


def get_principal(role: str) -> Principal:
    return DEFAULT_PRINCIPALS.get(role, DEFAULT_PRINCIPALS["viewer"])
