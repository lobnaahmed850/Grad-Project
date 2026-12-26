"""Who may do what. The one place tiers are turned into permissions.

    Tier 1  triage:       view pages, acknowledge alerts, add notes
    Tier 2  investigate:  + Packet Analyzer, Analytics, close/reopen/assign alerts, upload, retry, cancel
    Tier 3  senior:       + delete captures, change settings
    admin flag (any tier): manage user accounts

Endpoints declare the permission they need with Depends(require(Permission.X)).
"""
from __future__ import annotations

from enum import StrEnum


class Permission(StrEnum):
    VIEW = "view"                        # Overview, Alerts, Traffic, Devices, Map, Jobs, Data sources
    ALERTS_TRIAGE = "alerts.triage"      # acknowledge, add notes
    PACKETS_VIEW = "packets.view"        # Packet Analyzer, a flow's packets
    ANALYTICS_VIEW = "analytics.view"
    ALERTS_MANAGE = "alerts.manage"      # close, reopen, assign
    CAPTURES_UPLOAD = "captures.upload"
    JOBS_CONTROL = "jobs.control"        # retry, cancel
    CAPTURES_DELETE = "captures.delete"
    SETTINGS_WRITE = "settings.write"
    USERS_MANAGE = "users.manage"


MIN_TIER: dict[Permission, int] = {
    Permission.VIEW: 1,
    Permission.ALERTS_TRIAGE: 1,
    Permission.PACKETS_VIEW: 2,
    Permission.ANALYTICS_VIEW: 2,
    Permission.ALERTS_MANAGE: 2,
    Permission.CAPTURES_UPLOAD: 2,
    Permission.JOBS_CONTROL: 2,
    Permission.CAPTURES_DELETE: 3,
    Permission.SETTINGS_WRITE: 3,
}
ADMIN_ONLY = {Permission.USERS_MANAGE}


def allowed(tier: int, is_admin: bool, permission: Permission) -> bool:
    if permission in ADMIN_ONLY:
        return is_admin
    return tier >= MIN_TIER[permission]


def permissions_for(tier: int, is_admin: bool) -> list[str]:
    return [p.value for p in Permission if allowed(tier, is_admin, p)]


def needed_text(permission: Permission) -> str:
    return "an administrator" if permission in ADMIN_ONLY else f"Tier {MIN_TIER[permission]} or higher"
