"""Role-based access control. Deny by default: anything not listed here is refused."""

PERMISSIONS: dict[str, set[str]] = {
    "customer": {"view_dashboard"},
    "admin": {"view_dashboard", "list_users", "unlock_user", "view_audit"},
}


def is_allowed(role: str, permission: str) -> bool:
    return permission in PERMISSIONS.get(role, set())
