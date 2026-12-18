from datetime import timedelta

import aiohttp
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import STATE_HOME, STATE_NOT_HOME, STATE_OFF, STATE_ON, STATE_UNAVAILABLE, STATE_UNKNOWN
from homeassistant.helpers import device_registry as dr
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.ip_manager.const import CONF_HOSTS

from .conftest import URL


async def _setup(hass, entry, hosts=()):
    hass.config_entries.async_update_entry(entry, options={CONF_HOSTS: [str(h) for h in hosts]})
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()


async def _poll(hass, answers):
    answers["reply"]()
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=61))
    await hass.async_block_till_done()


def state(hass, entity_id):
    return hass.states.get(entity_id).state


async def test_counts_traffic_and_sync_without_any_host(hass, answers, entry):
    await _setup(hass, entry)
    assert entry.state is ConfigEntryState.LOADED
    assert state(hass, "sensor.ip_manager_hosts_down") == "1"
    assert state(hass, "sensor.ip_manager_devices_in_the_inbox") == "2"
    wan = hass.states.get("sensor.ip_manager_internet_download_24_h")
    assert float(wan.state) == 134.217728 and wan.attributes["unit_of_measurement"] == "GB"
    assert float(state(hass, "sensor.ip_manager_internet_upload_24_h")) == 40.47859712
    sync = hass.states.get("binary_sensor.ip_manager_router_sync")
    assert sync.state == STATE_ON and sync.attributes["device_class"] == "problem"
    assert sync.attributes["pending_changes"] == 1 and sync.attributes["last_result"] is None
    assert hass.states.async_entity_ids("device_tracker") == []
    assert not [e for e in hass.states.async_entity_ids("sensor") if "download" in e and "internet" not in e]


async def test_chosen_hosts_are_home_by_their_check_or_else_by_last_seen(hass, answers, entry):
    await _setup(hass, entry, hosts=(1, 2, 3, 4))
    assert state(hass, "device_tracker.nas") == STATE_HOME  # check answers
    assert state(hass, "device_tracker.tv") == STATE_NOT_HOME  # seen lately, but its check does not answer
    assert state(hass, "device_tracker.phone") == STATE_HOME  # no check: seen within offline_after
    assert state(hass, "device_tracker.printer") == STATE_NOT_HOME
    nas = hass.states.get("device_tracker.nas").attributes
    assert (nas["ip"], nas["mac"], nas["host_name"], nas["source_type"]) == (
        "10.0.10.10",
        "aa:bb:cc:00:00:10",
        "nas",
        "router",
    )
    assert float(state(hass, "sensor.nas_download_24_h")) == 2.0
    assert float(state(hass, "sensor.nas_upload_24_h")) == 0.5
    assert float(state(hass, "sensor.printer_download_24_h")) == 0  # no traffic in 24 h
    device = dr.async_get(hass).async_get_device_by_connection(
        (dr.CONNECTION_NETWORK_MAC, "aa:bb:cc:00:00:10"), entry.entry_id
    )
    assert device.name == "nas" and device.configuration_url == f"{URL}/hosts/1"
    tracker = hass.data["entity_registry"].async_get("device_tracker.nas")
    assert tracker.device_id == device.id and tracker.disabled_by is None
    answers["hosts"]["hosts"][1]["up"] = True
    answers["hosts"]["hosts"][2]["online"] = False
    await _poll(hass, answers)
    assert state(hass, "device_tracker.tv") == STATE_HOME
    assert state(hass, "device_tracker.phone") == STATE_NOT_HOME


async def test_a_host_deleted_in_ip_manager_becomes_unavailable(hass, answers, entry):
    await _setup(hass, entry, hosts=(1,))
    del answers["hosts"]["hosts"][0]
    answers["traffic"]["hosts"] = []
    await _poll(hass, answers)
    assert state(hass, "device_tracker.nas") == STATE_UNAVAILABLE
    assert state(hass, "sensor.nas_download_24_h") == STATE_UNAVAILABLE
    assert state(hass, "sensor.ip_manager_hosts_down") == "1"


async def test_no_traffic_sensors_while_telemetry_is_off(hass, answers, entry):
    answers["traffic"] = {"enabled": False, "wan": None, "hosts": []}
    answers["reply"]()
    await _setup(hass, entry, hosts=(1,))
    assert hass.states.get("sensor.ip_manager_internet_download_24_h") is None
    assert hass.states.get("sensor.nas_download_24_h") is None
    assert state(hass, "device_tracker.nas") == STATE_HOME


async def test_router_sync_follows_the_overview(hass, answers, entry):
    await _setup(hass, entry)
    sync = answers["status"]["sync"]
    sync.update(
        pending=0, last={"kind": "apply", "result": "applied", "started_at": "2026-12-18T09:00:01+00:00", "error": ""}
    )
    await _poll(hass, answers)
    s = hass.states.get("binary_sensor.ip_manager_router_sync")
    assert s.state == STATE_OFF and s.attributes["last_run"] == "2026-12-18T09:00:01+00:00"
    assert s.attributes["last_error"] is None
    sync["last"].update(result="failed", error="The router did not answer")
    await _poll(hass, answers)
    s = hass.states.get("binary_sensor.ip_manager_router_sync")
    assert s.state == STATE_ON and s.attributes["last_error"] == "The router did not answer"
    sync["router"] = False
    await _poll(hass, answers)
    assert state(hass, "binary_sensor.ip_manager_router_sync") == STATE_UNKNOWN


async def test_ip_manager_out_of_reach(hass, answers, entry):
    await _setup(hass, entry, hosts=(1,))
    answers["reply"](exc=aiohttp.ClientConnectionError())
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=61))
    await hass.async_block_till_done()
    assert state(hass, "sensor.ip_manager_hosts_down") == STATE_UNAVAILABLE
    assert state(hass, "device_tracker.nas") == STATE_UNAVAILABLE
    await _poll(hass, answers)
    assert state(hass, "device_tracker.nas") == STATE_HOME


async def test_unload(hass, answers, entry):
    await _setup(hass, entry)
    assert await hass.config_entries.async_unload(entry.entry_id)
    assert entry.state is ConfigEntryState.NOT_LOADED
