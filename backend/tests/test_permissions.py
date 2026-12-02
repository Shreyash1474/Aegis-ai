import pytest

from app.core.security.permissions import (
    Permission,
    get_permissions,
    has_permission,
)


@pytest.mark.parametrize("permission", list(Permission))
def test_admin_has_all_permissions(permission):
    assert has_permission("admin", permission)


@pytest.mark.parametrize(
    "permission",
    [
        Permission.VIEW_DASHBOARD,
        Permission.VIEW_THREATS,
        Permission.VIEW_INCIDENTS,
        Permission.ANALYZE_INCIDENTS,
        Permission.EXPORT_REPORTS,
        Permission.ANALYZE_PHISHING,
        Permission.VIEW_MODELS,
        Permission.MANAGE_SOURCES,
    ],
)
def test_analyst_allowed_permissions(permission):
    assert has_permission("analyst", permission)


@pytest.mark.parametrize(
    "permission",
    [
        Permission.RETRAIN_MODELS,
        Permission.MANAGE_USERS,
        Permission.VIEW_AUDIT_LOGS,
    ],
)
def test_analyst_cannot_perform_admin_actions(permission):
    assert not has_permission("analyst", permission)


@pytest.mark.parametrize(
    "permission",
    [
        Permission.VIEW_DEMO,
        Permission.VIEW_SAMPLE_REPORTS,
    ],
)
def test_demo_allowed_permissions(permission):
    assert has_permission("demo", permission)


@pytest.mark.parametrize(
    "permission",
    [
        p for p in Permission
        if p not in {
            Permission.VIEW_DEMO,
            Permission.VIEW_SAMPLE_REPORTS,
        }
    ],
)
def test_demo_cannot_access_real_infrastructure(permission):
    assert not has_permission("demo", permission)


@pytest.mark.parametrize(
    "role",
    ["unknown", "", "ADMIN", "superadmin"],
)
def test_unknown_roles_are_denied(role):
    for permission in Permission:
        assert not has_permission(role, permission)


def test_permission_list_is_sorted():
    permissions = get_permissions("analyst")
    assert permissions == sorted(permissions)


def test_unknown_role_has_no_permissions():
    assert get_permissions("unknown") == []
