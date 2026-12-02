from enum import StrEnum
from types import MappingProxyType


class Permission(StrEnum):
    VIEW_DASHBOARD = "dashboard:view"
    VIEW_THREATS = "threats:view"
    VIEW_INCIDENTS = "incidents:view"
    ANALYZE_INCIDENTS = "incidents:analyze"
    EXPORT_REPORTS = "reports:export"
    ANALYZE_PHISHING = "phishing:analyze"
    VIEW_MODELS = "models:view"
    RETRAIN_MODELS = "models:retrain"
    MANAGE_USERS = "users:manage"
    VIEW_AUDIT_LOGS = "audit:view"
    MANAGE_SOURCES = "sources:manage"
    VIEW_DEMO = "demo:view"
    VIEW_SAMPLE_REPORTS = "demo:reports"


ROLE_PERMISSIONS = MappingProxyType({
    "admin": frozenset(Permission),

    "analyst": frozenset({
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_THREATS,
        Permission.VIEW_INCIDENTS,
        Permission.ANALYZE_INCIDENTS,
        Permission.EXPORT_REPORTS,
        Permission.ANALYZE_PHISHING,
        Permission.VIEW_MODELS,
        Permission.MANAGE_SOURCES,
    }),

    "demo": frozenset({
        Permission.VIEW_DEMO,
        Permission.VIEW_SAMPLE_REPORTS,
    }),
})


def has_permission(
    role: str,
    permission: Permission,
) -> bool:
    return permission in ROLE_PERMISSIONS.get(
        role,
        frozenset(),
    )


def get_permissions(role: str) -> list[str]:
    return sorted(
        permission.value
        for permission in ROLE_PERMISSIONS.get(
            role,
            frozenset(),
        )
    )
