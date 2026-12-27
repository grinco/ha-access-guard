"""Lifting an IP ban against Home Assistant's real ban manager (DESIGN.md 0.2.0, Bans)."""

import asyncio
import os
import time
from ipaddress import ip_address

import pytest
from homeassistant.components.http.ban import KEY_BAN_MANAGER, KEY_FAILED_LOGIN_ATTEMPTS
from homeassistant.config import load_yaml_config_file
from homeassistant.core import Context
from homeassistant.exceptions import HomeAssistantError
from pytest_homeassistant_custom_component.common import async_capture_events

from custom_components.access_guard import bans
from custom_components.access_guard.const import DOMAIN
from custom_components.access_guard.diagnostics import async_get_config_entry_diagnostics

ATTACKER, OTHER = ip_address("203.0.113.9"), ip_address("198.51.100.7")


@pytest.fixture
async def banned(hass, loaded, tmp_path, monkeypatch):
    """Two real bans, written by Home Assistant itself to a file of the test's own."""
    manager = hass.http.app[KEY_BAN_MANAGER]
    monkeypatch.setattr(manager, "path", str(tmp_path / "ip_bans.yaml"))
    for addr in (OTHER, ATTACKER):
        await manager.async_add_ban(addr)
    hass.http.app[KEY_FAILED_LOGIN_ATTEMPTS][ATTACKER] = 5
    await loaded.runtime_data.async_refresh()
    return manager


async def unban(hass, ip, user):
    await hass.services.async_call(DOMAIN, "unban", {"ip": ip}, blocking=True, context=Context(user_id=user.id))


async def details(hass, user):
    return await hass.services.async_call(DOMAIN, "get_details", {}, blocking=True, return_response=True,
                                          context=Context(user_id=user.id))


async def test_an_admin_reads_the_bans_newest_first(hass, banned, hass_admin_user):
    listed = (await details(hass, hass_admin_user))["bans"]
    assert [b["ip"] for b in listed] == [str(ATTACKER), str(OTHER)]
    assert listed[0]["origin"] == "internet"


async def test_an_admin_lifts_one_ban_and_the_others_stay(hass, banned, hass_admin_user):
    events = async_capture_events(hass, f"{DOMAIN}_unbanned")
    await unban(hass, "203.0.113.9", hass_admin_user)
    assert ATTACKER not in banned.ip_bans_lookup and OTHER in banned.ip_bans_lookup
    assert ATTACKER not in hass.http.app[KEY_FAILED_LOGIN_ATTEMPTS], "its next mistake would ban it again"
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER)}, "the file still bans it at restart"
    assert [(e.data["ip"], e.data["by_user_id"]) for e in events] == [(str(ATTACKER), hass_admin_user.id)]
    assert len((await details(hass, hass_admin_user))["bans"]) == 1


async def test_home_assistant_reloads_what_was_written(hass, banned, hass_admin_user):
    await unban(hass, "203.0.113.9", hass_admin_user)
    await unban(hass, "198.51.100.7", hass_admin_user)
    await banned.async_load()
    assert banned.ip_bans_lookup == {}


@pytest.mark.parametrize("who", ["child", "nobody"])
async def test_only_a_signed_in_admin_lifts_a_ban(hass, banned, child, who):
    ctx = Context(user_id=child[0].id) if who == "child" else Context()
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call(DOMAIN, "unban", {"ip": "203.0.113.9"}, blocking=True, context=ctx)
    assert ATTACKER in banned.ip_bans_lookup


async def test_an_address_that_is_not_banned_is_refused(hass, banned, hass_admin_user):
    for ip in ("192.0.2.1", "not-an-ip"):
        with pytest.raises(HomeAssistantError):
            await unban(hass, ip, hass_admin_user)


async def test_with_bans_off_unban_is_refused_and_no_list_is_given(hass, loaded, hass_admin_user, monkeypatch):
    monkeypatch.setattr(bans, "_manager", lambda hass: None)
    await loaded.runtime_data.async_refresh()
    assert hass.data[DOMAIN].data["bans"] is None
    with pytest.raises(HomeAssistantError, match="not enabled"):
        await unban(hass, "203.0.113.9", hass_admin_user)


async def test_a_failed_write_keeps_the_ban(hass, banned, hass_admin_user, monkeypatch):
    def full_disk(path, snapshot, lifted):
        raise OSError("no space")
    monkeypatch.setattr(bans, "_write", full_disk)
    with pytest.raises(HomeAssistantError, match="the ban stays"):
        await unban(hass, "203.0.113.9", hass_admin_user)
    assert ATTACKER in banned.ip_bans_lookup and hass.http.app[KEY_FAILED_LOGIN_ATTEMPTS][ATTACKER] == 5
    assert str(ATTACKER) in load_yaml_config_file(banned.path)


async def test_a_ban_added_while_writing_is_written_too(hass, banned, hass_admin_user, monkeypatch):
    """Home Assistant puts a ban in memory before it appends; one racing the replace is kept."""
    real, late = bans._write, ip_address("192.0.2.77")
    calls = []

    def racing(path, snapshot, lifted):
        real(path, snapshot, lifted)
        if not calls:
            banned.ip_bans_lookup[late] = type(next(iter(banned.ip_bans_lookup.values())))(late)
        calls.append(len(snapshot))
    monkeypatch.setattr(bans, "_write", racing)
    await unban(hass, "203.0.113.9", hass_admin_user)
    assert calls == [1, 2]
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER), str(late)}


async def test_endless_new_bans_end_after_a_bounded_number_of_rounds(hass, banned, hass_admin_user, monkeypatch,
                                                                     caplog):
    real, n = bans._write, iter(range(1, 255))
    ban_type = type(next(iter(banned.ip_bans_lookup.values())))

    def flood(path, snapshot, lifted):
        real(path, snapshot, lifted)
        addr = ip_address("192.0.2.%d" % next(n))
        banned.ip_bans_lookup[addr] = ban_type(addr)
    monkeypatch.setattr(bans, "_write", flood)
    await unban(hass, "203.0.113.9", hass_admin_user)
    assert str(ATTACKER) not in load_yaml_config_file(banned.path), "an unban was undone"
    assert "will check it again" in caplog.text


async def test_a_later_failed_write_never_restores_the_lifted_ban(hass, banned, hass_admin_user, monkeypatch):
    """The first write already dropped it; putting it back in memory alone would diverge."""
    real, late = bans._write, ip_address("192.0.2.77")
    ban_type = type(next(iter(banned.ip_bans_lookup.values())))
    calls = []

    def then_fail(path, snapshot, lifted):
        calls.append(1)
        if len(calls) > 1:
            raise OSError("gone")
        real(path, snapshot, lifted)
        banned.ip_bans_lookup[late] = ban_type(late)
    monkeypatch.setattr(bans, "_write", then_fail)
    await unban(hass, "203.0.113.9", hass_admin_user)
    assert ATTACKER not in banned.ip_bans_lookup
    assert str(ATTACKER) not in load_yaml_config_file(banned.path)


async def test_diagnostics_count_bans_but_hold_no_address(hass, banned, loaded):
    diag = await async_get_config_entry_diagnostics(hass, loaded)
    assert diag["bans"] == 2
    assert "203.0.113.9" not in repr(diag) and "198.51.100.7" not in repr(diag)


async def test_a_home_assistant_without_the_ban_internals_still_runs(hass, loaded, hass_admin_user, monkeypatch):
    """A renamed internal turns bans off; sessions and sign-out keep working (upgrade safety)."""
    monkeypatch.setattr(bans, "KEY_BAN_MANAGER", None)
    await loaded.runtime_data.async_refresh()
    assert hass.data[DOMAIN].data["bans"] is None
    assert (await details(hass, hass_admin_user))["sessions"]
    with pytest.raises(HomeAssistantError, match="not enabled"):
        await unban(hass, "203.0.113.9", hass_admin_user)


async def test_a_ban_manager_of_another_shape_never_breaks_the_poll(hass, banned, loaded, monkeypatch):
    monkeypatch.setattr(banned, "ip_bans_lookup", {ATTACKER: object()})
    await loaded.runtime_data.async_refresh()
    assert loaded.runtime_data.last_update_success
    assert hass.data[DOMAIN].data["bans"] is None


# --- fault tolerance (DESIGN.md 0.4.0, bans): the file is checked again after an unban ---

async def recheck(loaded):
    loaded.runtime_data.ban_file.due = 0
    await loaded.runtime_data.async_refresh()


async def test_a_line_added_by_hand_since_startup_survives_an_unban(hass, banned, hass_admin_user):
    with open(banned.path, "a", encoding="utf8") as out:
        out.write('\n"192.0.2.55":\n  banned_at: "2026-12-01T00:00:00+00:00"\n')
    await unban(hass, "203.0.113.9", hass_admin_user)
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER), "192.0.2.55"}


async def test_a_ban_home_assistant_was_still_writing_does_not_come_back(hass, banned, loaded, hass_admin_user):
    """Home Assistant appends in the background: its line can land after the unban's write."""
    ban = banned.ip_bans_lookup[ATTACKER]
    await unban(hass, "203.0.113.9", hass_admin_user)
    banned._add_ban(ban)
    assert str(ATTACKER) in load_yaml_config_file(banned.path)
    await recheck(loaded)
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER)}


async def test_a_ban_missing_from_the_file_is_written_by_the_check(hass, banned, loaded, hass_admin_user):
    await unban(hass, "203.0.113.9", hass_admin_user)
    late = ip_address("192.0.2.77")
    banned.ip_bans_lookup[late] = type(banned.ip_bans_lookup[OTHER])(late)
    await recheck(loaded)
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER), str(late)}


async def test_an_address_banned_again_after_an_unban_stays_banned(hass, banned, loaded, hass_admin_user):
    await unban(hass, "203.0.113.9", hass_admin_user)
    await banned.async_add_ban(ATTACKER)
    await recheck(loaded)
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER), str(ATTACKER)}


async def test_a_failed_check_is_tried_again(hass, banned, loaded, hass_admin_user, monkeypatch):
    ban = banned.ip_bans_lookup[ATTACKER]
    await unban(hass, "203.0.113.9", hass_admin_user)
    banned._add_ban(ban)
    real = bans._write

    def full_disk(*args):
        raise OSError("no space")
    monkeypatch.setattr(bans, "_write", full_disk)
    await recheck(loaded)
    assert loaded.runtime_data.last_update_success, "a full disk took the sessions sensor down"
    monkeypatch.setattr(bans, "_write", real)
    await recheck(loaded)
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER)}


async def test_the_file_is_left_alone_once_it_is_right(hass, banned, loaded, hass_admin_user, monkeypatch):
    await unban(hass, "203.0.113.9", hass_admin_user)
    await recheck(loaded)
    assert loaded.runtime_data.ban_file.due is None and loaded.runtime_data.ban_file.lifted == set()
    calls = []
    monkeypatch.setattr(bans, "_matches", lambda *a: calls.append(a) or True)
    await loaded.runtime_data.async_refresh()
    assert calls == []


async def test_a_file_that_cannot_be_read_is_not_overwritten(hass, banned, hass_admin_user):
    with open(banned.path, "w", encoding="utf8") as out:
        out.write("192.0.2.55: [broken\n")
    with pytest.raises(HomeAssistantError, match="the ban stays"):
        await unban(hass, "203.0.113.9", hass_admin_user)
    assert ATTACKER in banned.ip_bans_lookup
    with open(banned.path, encoding="utf8") as f:
        assert f.read() == "192.0.2.55: [broken\n"


async def test_a_crash_while_writing_leaves_the_old_file(hass, banned, hass_admin_user, monkeypatch, tmp_path):
    def crash(src, dst):
        raise OSError("power cut")
    with open(banned.path, encoding="utf8") as f:
        before = f.read()
    monkeypatch.setattr(bans.os, "replace", crash)
    with pytest.raises(HomeAssistantError, match="the ban stays"):
        await unban(hass, "203.0.113.9", hass_admin_user)
    with open(banned.path, encoding="utf8") as f:
        assert f.read() == before
    assert [p.name for p in tmp_path.glob("ip_bans*")] == ["ip_bans.yaml"], "a temporary file was left"


async def test_the_file_keeps_its_permissions(hass, banned, hass_admin_user):
    os.chmod(banned.path, 0o600)
    await unban(hass, "203.0.113.9", hass_admin_user)
    assert os.stat(banned.path).st_mode & 0o777 == 0o600


async def test_two_unbans_at_once_both_hold(hass, banned, hass_admin_user, monkeypatch):
    real, running, overlaps = bans._write, [], []

    def slow(*args):
        overlaps.extend(running)
        running.append(1)
        time.sleep(0.05)
        real(*args)
        running.pop()
    monkeypatch.setattr(bans, "_write", slow)
    await asyncio.gather(unban(hass, "203.0.113.9", hass_admin_user), unban(hass, "198.51.100.7", hass_admin_user))
    assert not load_yaml_config_file(banned.path)
    assert overlaps == [], "two writes shared one temporary file"


async def test_a_later_failed_write_is_repaired_by_the_check(hass, banned, loaded, hass_admin_user, monkeypatch):
    real, late, calls = bans._write, ip_address("192.0.2.77"), []
    ban_type = type(banned.ip_bans_lookup[OTHER])

    def then_fail(*args):
        calls.append(1)
        if len(calls) > 1:
            raise OSError("gone")
        real(*args)
        banned.ip_bans_lookup[late] = ban_type(late)
    monkeypatch.setattr(bans, "_write", then_fail)
    await unban(hass, "203.0.113.9", hass_admin_user)
    monkeypatch.setattr(bans, "_write", real)
    assert loaded.runtime_data.ban_file.due is not None, "no check was scheduled"
    await recheck(loaded)
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER), str(late)}


@pytest.mark.parametrize("fault", [OSError("disk"), ValueError("a line that cannot be encoded"), RuntimeError("?")])
async def test_any_fault_while_writing_leaves_the_ban_as_it_was(hass, banned, hass_admin_user, monkeypatch, fault):
    """Review 2026-12-28 F1: not only the errors expected of a file."""
    before = open(banned.path, encoding="utf8").read()

    def broken(*args, **kwargs):
        raise fault
    monkeypatch.setattr(bans.yaml_util, "dump", broken)
    with pytest.raises(HomeAssistantError, match="the ban stays"):
        await unban(hass, "203.0.113.9", hass_admin_user)
    assert ATTACKER in banned.ip_bans_lookup
    assert open(banned.path, encoding="utf8").read() == before
    assert not os.path.exists(banned.path + ".access_guard")


async def test_an_unban_that_is_cut_off_is_still_checked(hass, banned, loaded, hass_admin_user, monkeypatch):
    real = bans._write
    monkeypatch.setattr(bans, "_write", lambda *a: (_ for _ in ()).throw(asyncio.CancelledError()))
    with pytest.raises(asyncio.CancelledError):
        await loaded.runtime_data.ban_file.async_unban(ATTACKER)
    monkeypatch.setattr(bans, "_write", real)
    diag = await async_get_config_entry_diagnostics(hass, loaded)
    assert diag["ban_file_check_pending"] is True
    await recheck(loaded)
    assert set(load_yaml_config_file(banned.path)) == {str(OTHER)}
    await recheck(loaded)
    assert (await async_get_config_entry_diagnostics(hass, loaded))["ban_file_check_pending"] is False
