"""Home Assistant's IP bans: list them, lift one. Home Assistant itself has no remove.

The ban manager is internal, like hass.auth (DESIGN.md 0.2.0). It keeps the bans in memory and
appends each new one to ip_bans.yaml from the executor; lifting one means rewriting that file
while Home Assistant may be appending to it.
"""

import asyncio
import logging
import os
import shutil
from contextlib import suppress
from ipaddress import ip_address

from homeassistant.config import load_yaml_config_file
from homeassistant.exceptions import HomeAssistantError
from homeassistant.util import yaml as yaml_util

_LOGGER = logging.getLogger(__name__)
try:
    from homeassistant.components.http.ban import ATTR_BANNED_AT, KEY_BAN_MANAGER, KEY_FAILED_LOGIN_ATTEMPTS
except ImportError:  # internal: without it bans are off, and the rest of Access Guard still runs
    KEY_BAN_MANAGER = None
MAX_ROUNDS = 10
CHECK_AFTER = 10        # seconds: long enough for an append Home Assistant had queued


def _app(hass):
    return getattr(getattr(hass, "http", None), "app", None)


def _manager(hass):
    app = _app(hass)
    return app.get(KEY_BAN_MANAGER) if app is not None and KEY_BAN_MANAGER is not None else None


def banned(hass):
    """The banned addresses (ip_address -> IpBan), or None when bans are not loaded."""
    lookup = getattr(_manager(hass), "ip_bans_lookup", None)
    return lookup if isinstance(lookup, dict) else None


def listing(hass):
    """Plain rows, newest first; None when bans are not loaded or not the shape expected.

    It runs on every poll: a change in Home Assistant's ban manager must not stop
    the poll.
    """
    lookup = banned(hass)
    if lookup is None:
        return None
    try:
        rows = [{"ip": str(b.ip_address), "banned_at": b.banned_at.isoformat()} for b in lookup.values()]
    except AttributeError:
        return None
    return sorted(rows, key=lambda r: r["banned_at"], reverse=True)


def _address(key):
    try:
        return ip_address(str(key))
    except ValueError:
        return None


def _read(path):
    """The file as Home Assistant loads it; an unreadable one raises HomeAssistantError."""
    try:
        return load_yaml_config_file(path)
    except FileNotFoundError:
        return {}


def _write(path, bans, lifted):
    """The bans in memory, plus lines only the file has (added by hand), without the `lifted`.

    Written beside the file, flushed to disk and then swapped in, so a crash or a full disk
    leaves the old file whole.
    """
    path = os.path.realpath(path)
    current = {b.ip_address for b in bans}
    entries = [{key: info} for key, info in _read(path).items()
               if (addr := _address(key)) not in current and addr not in lifted]
    entries += [{str(b.ip_address): {ATTR_BANNED_AT: b.banned_at.isoformat()}} for b in bans]
    tmp = path + ".access_guard"
    try:
        with open(tmp, "w", encoding="utf8") as out:
            out.write("".join("\n" + yaml_util.dump(entry) for entry in entries))
            out.flush()
            os.fsync(out.fileno())
        if os.path.exists(path):
            shutil.copymode(path, tmp)
        os.replace(tmp, path)
    except Exception:
        with suppress(OSError):
            os.remove(tmp)
        raise


def _matches(path, current, lifted):
    """Whether the file holds every ban in memory and none that was lifted."""
    in_file = {_address(key) for key in _read(path)}
    return current <= in_file and not in_file & lifted


class BanFile:
    """Lifts bans, and checks the file afterwards until it is right.

    Home Assistant appends a new ban in the background, so its line can land after the write that
    lifted it, or in the file just replaced. The check on a later poll finds and repairs both.
    """

    def __init__(self, hass):
        self.hass = hass
        self.lifted = set()     # lifted since the file was last found right
        self.due = None         # when to check the file (loop time); None: nothing to check
        self._lock = asyncio.Lock()
        self._warned = False

    async def _save(self, m):
        """Write until no ban was added meanwhile; True if that took at most MAX_ROUNDS."""
        for _ in range(MAX_ROUNDS):
            snapshot = list(m.ip_bans_lookup.values())
            await self.hass.async_add_executor_job(_write, m.path, snapshot, frozenset(self.lifted))
            if m.ip_bans_lookup.keys() == {b.ip_address for b in snapshot}:
                return True
        return False

    async def async_unban(self, addr):
        """Lift the ban on `addr` (already checked by policy.check_unban)."""
        async with self._lock:
            m = _manager(self.hass)
            attempts = _app(self.hass)[KEY_FAILED_LOGIN_ATTEMPTS]
            if (ban := m.ip_bans_lookup.pop(addr, None)) is None:
                return                                  # another unban lifted it while this one waited
            failures = attempts.pop(addr, None)         # else its next mistake bans it again at once
            self.lifted.add(addr)
            self.due = self.hass.loop.time() + CHECK_AFTER          # also if this is cut off
            try:
                saved = await self._save(m)
            except Exception as err:  # noqa: BLE001 - whatever it is, a half-done unban is worse
                if not await self._still_banned(m.path, addr):
                    saved = False                       # a first write dropped it; a later one failed
                else:
                    self.lifted.discard(addr)
                    m.ip_bans_lookup.setdefault(addr, ban)
                    if failures is not None:
                        attempts[addr] = failures
                    raise HomeAssistantError(
                        "could not write ip_bans.yaml (%s); the ban stays" % type(err).__name__) from None
            if not saved:
                _LOGGER.warning("ip_bans.yaml may miss a ban added while lifting one; Access Guard will check it again")

    async def _still_banned(self, path, addr):
        """After a failed save. A file that cannot be read counts as still banning it."""
        try:
            return addr in {_address(k) for k in await self.hass.async_add_executor_job(_read, path)}
        except Exception:  # noqa: BLE001
            return True

    async def async_check(self):
        """On each poll: once an unban has settled, compare the file with memory and repair it."""
        if self.due is None or self.hass.loop.time() < self.due:
            return
        async with self._lock:
            if banned(self.hass) is None:
                return
            m = _manager(self.hass)
            current = set(m.ip_bans_lookup)
            try:
                if await self.hass.async_add_executor_job(_matches, m.path, current, self.lifted - current):
                    self.lifted.clear()
                    self.due, self._warned = None, False
                    return
                await self._save(m)
            except Exception as err:  # noqa: BLE001
                if not self._warned:
                    self._warned = True
                    _LOGGER.warning("could not check ip_bans.yaml after lifting a ban (%s); trying again on each poll",
                                    type(err).__name__)
            self.due = self.hass.loop.time() + CHECK_AFTER
