"""Administrators without multi-factor authentication, as one repairs issue (DESIGN.md 0.3.0, #2; 0.4.0).

Every account can list repairs through the API, so the issue names nobody: `get_details` does. It
is deleted once it is no longer true, so nothing lingers.
"""

from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN

ISSUE = "admin_without_mfa"


def admins_without_mfa(users, enabled):
    """The active, non-system administrators whose `enabled[user.id]` is false."""
    return [u for u in users if u.is_active and u.is_admin and not u.system_generated and not enabled.get(u.id)]


class MfaWatch:
    def __init__(self, hass):
        self.hass = hass
        self.modules = 0
        self.missing = []         # for get_details

    async def async_update(self, users):
        auth = self.hass.auth
        self.modules = len(auth.auth_mfa_modules)
        missing = []
        if self.modules:        # without a module nobody can enable MFA: an issue would be noise
            admins = admins_without_mfa(users, {})
            enabled = {u.id: bool(await auth.async_get_enabled_mfa(u)) for u in admins}
            missing = admins_without_mfa(admins, enabled)
        self.missing = [{"user": u.name, "user_id": u.id} for u in missing]
        if missing:
            ir.async_create_issue(self.hass, DOMAIN, ISSUE, is_fixable=False,
                                  severity=ir.IssueSeverity.WARNING, translation_key=ISSUE)
        else:
            ir.async_delete_issue(self.hass, DOMAIN, ISSUE)

    def count(self):
        return len(self.missing)

    def clear(self):
        """At unload: Access Guard's issue goes with it."""
        self.missing = []
        ir.async_delete_issue(self.hass, DOMAIN, ISSUE)
