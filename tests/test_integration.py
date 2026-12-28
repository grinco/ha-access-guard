"""Phase 1 against a real Home Assistant: sessions, events, sign-out, activity, diagnostics."""

from datetime import timedelta

import pytest
from homeassistant.core import Context
from homeassistant.exceptions import HomeAssistantError
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import (MockConfigEntry, async_capture_events,
                                                          async_fire_time_changed)

from custom_components.access_guard.const import DOMAIN, SCAN_INTERVAL
from custom_components.access_guard.diagnostics import async_get_config_entry_diagnostics
from custom_components.access_guard.policy import handle



def rows(hass):
    return hass.data[DOMAIN].data["rows"]


async def tick(hass):
    async_fire_time_changed(hass, dt_util.utcnow() + SCAN_INTERVAL + timedelta(seconds=1))
    # The coordinator polls in a background task, which block_till_done does not wait for by default.
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_sessions_are_listed_by_handle(hass, loaded, child):
    user, token = child
    row = next(r for r in rows(hass) if r["user"] == "Robin Example")
    assert row["handle"] == handle(token.id)
    assert row["client"] == "Android app" and row["origin"] == "internet"


async def details(hass, ctx):
    return await hass.services.async_call(DOMAIN, "get_details", {}, blocking=True, return_response=True, context=ctx)


async def test_only_an_administrator_reads_anything(hass, loaded, child, hass_admin_user, hass_ws_client):
    """HACS review 2026-11-04, point 3, and the operator 2026-12-28: every account can read states,
    notifications and repairs, so none of them names a person, a login or an address."""
    user, token = child
    hass.services.async_register("light", "turn_on", lambda call: None)
    await hass.services.async_call("light", "turn_on", {"entity_id": "light.lamp"}, blocking=True,
                                   context=Context(user_id=user.id))
    new = await hass.auth.async_create_refresh_token(user, client_id="https://home.example.org/")
    new.last_used_ip = "203.0.113.9"
    await tick(hass)
    got = await details(hass, Context(user_id=hass_admin_user.id))
    row = next(r for r in got["sessions"] if r["handle"] == handle(token.id))
    assert (row["user"], row["client"], row["ip"]) == ("Robin Example", "Android app", "203.0.113.9")
    assert [(r["who"], r["action"]) for r in got["activity"]] == [("Robin Example", "light.turn_on")]
    assert [(a["kind"], a["handle"]) for a in got["alerts"]] == [("non_admin_internet", handle(new.id))]
    assert "Robin Example signed in" in got["alerts"][0]["message"] and got["alerts"][0]["at"]
    for ctx in (Context(user_id=user.id), Context()):
        with pytest.raises(HomeAssistantError):
            await details(hass, ctx)
    from homeassistant.helpers import issue_registry as ir
    seen = repr([s.as_dict() for s in hass.states.async_all()]) + repr(hass.data["persistent_notification"])
    seen += repr(ir.async_get(hass).issues)
    assert hass.data["persistent_notification"], "no notification was raised"
    assert not [x for x in ("Robin", "203.0.113.9", "Android app", handle(token.id), handle(new.id), user.id) if x in seen]


async def test_no_sensor_is_left_after_an_upgrade(hass, child):
    from homeassistant.helpers import entity_registry as er
    entry = MockConfigEntry(domain=DOMAIN, data={}, options={})
    entry.add_to_hass(hass)
    reg = er.async_get(hass)
    for name in ("sessions", "activity", "bans"):
        reg.async_get_or_create("sensor", DOMAIN, f"{entry.entry_id}_{name}", config_entry=entry)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert er.async_entries_for_config_entry(reg, entry.entry_id) == []
    assert [s for s in hass.states.async_all() if DOMAIN in s.entity_id] == []


async def test_activity_and_alerts_survive_a_reload(hass, loaded, child, hass_admin_user):
    hass.services.async_register("light", "turn_on", lambda call: None)
    await hass.services.async_call("light", "turn_on", {"entity_id": "light.lamp"}, blocking=True,
                                   context=Context(user_id=child[0].id))
    new = await hass.auth.async_create_refresh_token(child[0], client_id="https://home.example.org/")
    new.last_used_ip = "203.0.113.9"
    await tick(hass)
    admin = Context(user_id=hass_admin_user.id)
    before = await details(hass, admin)
    assert before["activity"] and before["alerts"]
    assert await hass.config_entries.async_reload(loaded.entry_id)
    after = await details(hass, admin)
    assert (after["activity"], after["alerts"]) == (before["activity"], before["alerts"])


async def test_a_damaged_history_is_not_fatal_and_removal_deletes_it(hass, child, hass_storage):
    key = f"{DOMAIN}.history"
    hass_storage[key] = {"version": 1, "minor_version": 1, "key": key,
                         "data": {"activity": ["junk", {"who": "Robin Example"}], "alerts": 7}}
    entry = MockConfigEntry(domain=DOMAIN, data={}, options={})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    coord = entry.runtime_data
    assert (coord.activity, coord.alerts) == ([{"who": "Robin Example"}], [])
    assert await hass.config_entries.async_remove(entry.entry_id)
    assert key not in hass_storage


async def test_activity_and_alerts_are_bounded(hass, loaded, child, hass_admin_user):
    hass.services.async_register("light", "turn_on", lambda call: None)
    for n in range(30):
        await hass.services.async_call("light", "turn_on", {"entity_id": "light.l%d" % n}, blocking=True,
                                       context=Context(user_id=child[0].id))
    coord = loaded.runtime_data
    coord._report([dict.fromkeys(("handle", "ip"), None) | {"kind": "k", "message": str(n)} for n in range(30)])
    await hass.async_block_till_done()
    got = await details(hass, Context(user_id=hass_admin_user.id))
    assert [r["target"] for r in got["activity"]] == ["light.l%d" % n for n in range(29, 4, -1)]
    assert [a["message"] for a in got["alerts"]] == [str(n) for n in range(29, 4, -1)]


async def test_no_credential_reaches_state_events_or_diagnostics(hass, loaded, child, hass_admin_user):
    """Principle 1. Every login's token, JWT key and id is a secret; none may surface."""
    events = async_capture_events(hass, f"{DOMAIN}_new_login")
    user, _ = child
    await hass.auth.async_create_refresh_token(user, client_id="https://home.example.org/")
    await tick(hass)
    secrets = [s for u in await hass.auth.async_get_users() for t in u.refresh_tokens.values()
               for s in (t.token, t.jwt_key, t.id)]
    blob = repr(await details(hass, Context(user_id=hass_admin_user.id)))
    blob += repr([e.data for e in events]) + repr(await async_get_config_entry_diagnostics(hass, loaded))
    assert events, "the new login fired no event"
    assert not [s for s in secrets if s in blob]


async def test_diagnostics_hold_no_address_or_name(hass, loaded, child):
    """Diagnostics get attached to public bug reports: an allowlist, not a blocklist."""
    diag = repr(await async_get_config_entry_diagnostics(hass, loaded))
    assert "203.0.113.9" not in diag and "Robin" not in diag and handle(child[1].id) not in diag


async def test_new_login_fires_once_and_not_at_startup(hass, child):
    events = async_capture_events(hass, f"{DOMAIN}_new_login")
    from pytest_homeassistant_custom_component.common import MockConfigEntry
    entry = MockConfigEntry(domain=DOMAIN, data={}, options={})
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    await tick(hass)
    assert events == [], "existing logins were announced as new"
    user, _ = child
    new = await hass.auth.async_create_refresh_token(user, client_id="https://home.example.org/")
    await tick(hass)
    await tick(hass)
    assert [e.data["handle"] for e in events] == [handle(new.id)]
    d = events[0].data
    assert d["user_name"] == "Robin Example" and d["client"] == "browser: home.example.org"
    assert d["token_type"] == "normal"


async def test_admin_signs_out_one_login_and_the_account_stays(hass, loaded, child, hass_admin_user):
    """Operator 2026-10-28: remove specific sessions, never lock the account out."""
    user, token = child
    other = await hass.auth.async_create_refresh_token(user, client_id="https://home.example.org/")
    removed = async_capture_events(hass, f"{DOMAIN}_login_removed")
    await hass.services.async_call(DOMAIN, "sign_out", {"handle": handle(token.id)}, blocking=True,
                                   context=Context(user_id=hass_admin_user.id))
    await hass.async_block_till_done()
    assert hass.auth.async_get_refresh_token(token.id) is None
    assert hass.auth.async_get_refresh_token(other.id) is not None, "another session was ended too"
    assert (await hass.auth.async_get_user(user.id)).is_active
    again = await hass.auth.async_create_refresh_token(user, client_id="https://home-assistant.io/android")
    assert again is not None
    assert handle(token.id) not in [r["handle"] for r in rows(hass)], "it is still listed"
    assert [(e.data["handle"], e.data["removed_by"]) for e in removed] == [(handle(token.id), "access_guard")]


async def test_sign_out_user_ends_every_session_of_one_person_only(hass, loaded, child, hass_admin_user):
    user, token = child
    other = await hass.auth.async_create_refresh_token(user, client_id="https://home.example.org/")
    admin_tok = await hass.auth.async_create_refresh_token(hass_admin_user, client_id="https://home-assistant.io/iOS")
    await hass.services.async_call(DOMAIN, "sign_out_user", {"user_id": user.id}, blocking=True,
                                   context=Context(user_id=hass_admin_user.id))
    assert hass.auth.async_get_refresh_token(token.id) is None
    assert hass.auth.async_get_refresh_token(other.id) is None
    assert hass.auth.async_get_refresh_token(admin_tok.id) is not None
    assert (await hass.auth.async_get_user(user.id)).is_active


@pytest.mark.parametrize("who", ["child", "nobody"])
async def test_sign_out_is_refused_without_an_admin_caller(hass, loaded, child, hass_admin_user, who):
    """The integration is the boundary: any account can call an action through the API."""
    user, token = child
    admin_tok = await hass.auth.async_create_refresh_token(hass_admin_user, client_id="https://home-assistant.io/iOS")
    ctx = Context(user_id=user.id) if who == "child" else Context()
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call(DOMAIN, "sign_out", {"handle": handle(admin_tok.id)}, blocking=True, context=ctx)
    assert hass.auth.async_get_refresh_token(admin_tok.id) is not None


async def test_system_logins_are_never_signed_out(hass, loaded, hass_admin_user):
    sysuser = await hass.auth.async_create_system_user("Supervisor", group_ids=["system-admin"])
    tok = await hass.auth.async_create_refresh_token(sysuser)
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call(DOMAIN, "sign_out", {"handle": handle(tok.id)}, blocking=True,
                                       context=Context(user_id=hass_admin_user.id))
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call(DOMAIN, "sign_out_user", {"user_id": sysuser.id}, blocking=True,
                                       context=Context(user_id=hass_admin_user.id))
    assert hass.auth.async_get_refresh_token(tok.id) is not None


async def test_unknown_handle_is_an_error_not_a_silent_success(hass, loaded, hass_admin_user):
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call(DOMAIN, "sign_out", {"handle": "000000000000"}, blocking=True,
                                       context=Context(user_id=hass_admin_user.id))


async def test_activity_names_the_person_and_skips_automations(hass, loaded, child, caplog):
    user, _ = child
    hass.services.async_register("light", "turn_on", lambda call: None)
    await hass.services.async_call("light", "turn_on", {"entity_id": "light.lamp"}, blocking=True,
                                   context=Context(user_id=user.id))
    await hass.services.async_call("light", "turn_on", {"entity_id": "light.other"}, blocking=True,
                                   context=Context())
    await hass.async_block_till_done()
    log = loaded.runtime_data.activity
    assert [(r["who"], r["action"], r["target"]) for r in log] == [("Robin Example", "light.turn_on", "light.lamp")]
    assert "Traceback" not in caplog.text and "Error" not in caplog.text, caplog.text


async def test_a_non_admin_learns_nothing_about_handles(hass, loaded, child):
    """The caller is checked before the handle: a real and a made-up handle refuse alike."""
    user, token = child
    msgs = []
    for h in (handle(token.id), "000000000000"):
        with pytest.raises(HomeAssistantError) as err:
            await hass.services.async_call(DOMAIN, "sign_out", {"handle": h}, blocking=True,
                                           context=Context(user_id=user.id))
        msgs.append(str(err.value))
    assert msgs[0] == msgs[1], msgs


async def test_a_sign_out_is_logged_with_who_and_which(hass, loaded, child, hass_admin_user, caplog):
    """Review 2026-10-28 F4: the only mutating action leaves a log line (no secret in it)."""
    import logging
    caplog.set_level(logging.INFO, logger="custom_components.access_guard")
    user, token = child
    await hass.services.async_call(DOMAIN, "sign_out", {"handle": handle(token.id)}, blocking=True,
                                   context=Context(user_id=hass_admin_user.id))
    line = [r.getMessage() for r in caplog.records if "signed out" in r.getMessage()]
    assert line and hass_admin_user.id in line[0] and handle(token.id) in line[0], line
    assert token.token not in caplog.text and token.jwt_key not in caplog.text


async def test_a_failure_reading_logins_never_logs_a_login(hass, loaded, child, caplog, monkeypatch):
    """Review F6: Home Assistant's RefreshToken repr holds its token and JWT key, so an
    exception that carries one must not reach the log."""
    user, token = child
    import custom_components.access_guard.coordinator as co

    def boom(users):
        raise AttributeError(repr(token))
    monkeypatch.setattr(co, "snapshot", boom)
    await tick(hass)
    assert token.token not in caplog.text and token.jwt_key not in caplog.text
    assert "could not read" in caplog.text


async def test_activity_skips_the_frontend_reporting_its_own_errors(hass, loaded, child):
    """Seen live 2026-10-28: an open browser calls system_log.write under its user whenever a
    script errors, which is not something the person did."""
    user, _ = child
    hass.services.async_register("system_log", "write", lambda call: None)
    hass.services.async_register("light", "turn_on", lambda call: None)
    await hass.services.async_call("system_log", "write", {"message": "x"}, blocking=True,
                                   context=Context(user_id=user.id))
    await hass.services.async_call("light", "turn_on", {"entity_id": "light.lamp"}, blocking=True,
                                   context=Context(user_id=user.id))
    await hass.async_block_till_done()
    assert [r["action"] for r in loaded.runtime_data.activity] == ["light.turn_on"]


async def test_an_entry_from_0_1_loads_and_its_options_form_opens(hass, child):
    """Upgrade safety: 0.1.x options only had the country file and the WAN sensor."""
    from pytest_homeassistant_custom_component.common import MockConfigEntry
    entry = MockConfigEntry(domain=DOMAIN, title="Access Guard", data={},
                            options={"geo_path": "/config/access_guard/x.csv.gz", "home_wan_entity": "sensor.wan"})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert rows(hass)
    flow = await hass.config_entries.options.async_init(entry.entry_id)
    assert flow["type"] == "form" and not flow["errors"]
    det = entry.runtime_data.detector
    assert det.failures_before_login == 1 and "sensitive_first" in det.rules
