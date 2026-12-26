"""The tier table, checked in code and over HTTP. Later phases add their endpoints to ENDPOINT_RULES."""
import pytest

from app.permissions import Permission, allowed, permissions_for

# (tier, is_admin) -> permissions expected. This IS the agreed table; change it only on purpose.
EXPECTED = {
    (1, False): {"view", "alerts.triage"},
    (2, False): {"view", "alerts.triage", "packets.view", "analytics.view", "alerts.manage",
                 "captures.upload", "jobs.control"},
    (3, False): {"view", "alerts.triage", "packets.view", "analytics.view", "alerts.manage",
                 "captures.upload", "jobs.control", "captures.delete", "settings.write"},
}


@pytest.mark.parametrize("tier", [1, 2, 3])
def test_tier_table(tier):
    assert set(permissions_for(tier, False)) == EXPECTED[(tier, False)]
    assert set(permissions_for(tier, True)) == EXPECTED[(tier, False)] | {"users.manage"}


def test_admin_flag_adds_only_user_management():
    assert allowed(1, True, Permission.USERS_MANAGE)
    assert not allowed(1, True, Permission.CAPTURES_DELETE)
    assert not allowed(3, False, Permission.USERS_MANAGE)


# (method, path, json body, account that must be allowed, accounts that must get 403)
ENDPOINT_RULES = [
    ("GET", "/api/settings", None, "tier1", []),
    ("PUT", "/api/settings", {"refresh_interval_s": 60}, "tier3", ["tier1", "tier2", "admin"]),
    ("GET", "/api/users", None, "admin", ["tier1", "tier2", "tier3"]),
]


@pytest.mark.parametrize("method, path, body, ok_as, denied", ENDPOINT_RULES)
def test_endpoint_access(client, users, method, path, body, ok_as, denied):
    assert client.request(method, path, json=body).status_code == 401            # not signed in
    assert client.request(method, path, json=body, headers=users[ok_as]).status_code == 200
    for who in denied:
        r = client.request(method, path, json=body, headers=users[who])
        assert r.status_code == 403, (who, r.text)


def test_health_stays_public(client):
    assert client.get("/health").status_code == 200   # the dashboard probes it before sign-in
