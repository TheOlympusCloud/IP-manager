import aiohttp
from homeassistant import config_entries
from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er

from custom_components.ip_manager.const import CONF_HOSTS, DOMAIN

from .conftest import TOKEN, URL


async def _start(hass):
    return await hass.config_entries.flow.async_init(DOMAIN, context={"source": config_entries.SOURCE_USER})


async def test_setup_from_the_ui_checks_the_token(hass, answers, aioclient_mock):
    result = await _start(hass)
    assert result["type"] is FlowResultType.FORM and result["errors"] == {}
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_URL: f" {URL}/ ", CONF_TOKEN: TOKEN, CONF_VERIFY_SSL: True}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY and result["title"] == "ipam.test"
    assert result["data"] == {CONF_URL: URL, CONF_TOKEN: TOKEN, CONF_VERIFY_SSL: True}
    method, url, _, headers = aioclient_mock.mock_calls[0]
    assert str(url) == f"{URL}/api/v1/status" and headers["Authorization"] == f"Bearer {TOKEN}"
    await hass.async_block_till_done()
    assert hass.config_entries.async_entries(DOMAIN)[0].state is config_entries.ConfigEntryState.LOADED


async def test_a_refused_token_or_no_answer_shows_an_error_and_keeps_what_was_typed(hass, answers):
    form = {CONF_URL: URL, CONF_TOKEN: "ipm_wrong", CONF_VERIFY_SSL: False}
    result = await _start(hass)
    answers["reply"](401)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], form)
    assert result["type"] is FlowResultType.FORM and result["errors"] == {"base": "invalid_auth"}
    suggested = {str(k): k.description["suggested_value"] for k in result["data_schema"].schema}
    assert suggested[CONF_URL] == URL and suggested[CONF_VERIFY_SSL] is False  # what was typed is kept
    answers["reply"](403)  # the token lacks the read scope
    result = await hass.config_entries.flow.async_configure(result["flow_id"], form)
    assert result["errors"] == {"base": "invalid_auth"}
    answers["reply"](exc=aiohttp.ClientConnectionError())
    result = await hass.config_entries.flow.async_configure(result["flow_id"], form)
    assert result["errors"] == {"base": "cannot_connect"}
    answers["reply"](500)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], form)
    assert result["errors"] == {"base": "cannot_connect"}
    answers["reply"]()
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {**form, CONF_TOKEN: TOKEN})
    assert result["type"] is FlowResultType.CREATE_ENTRY and result["data"][CONF_VERIFY_SSL] is False


async def test_the_same_url_is_set_up_once(hass, answers, entry):
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_URL: f"{URL}/", CONF_TOKEN: TOKEN, CONF_VERIFY_SSL: True}
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "already_configured"


async def test_an_expired_token_asks_for_a_new_one(hass, answers, entry):
    answers["reply"](401)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is config_entries.ConfigEntryState.SETUP_ERROR
    [flow] = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert flow["context"]["source"] == config_entries.SOURCE_REAUTH and flow["step_id"] == "reauth_confirm"
    result = await hass.config_entries.flow.async_configure(flow["flow_id"], {CONF_TOKEN: "ipm_still_wrong"})
    assert result["errors"] == {"base": "invalid_auth"}
    answers["reply"]()
    result = await hass.config_entries.flow.async_configure(flow["flow_id"], {CONF_TOKEN: "ipm_new"})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "reauth_successful"
    await hass.async_block_till_done()
    assert entry.data[CONF_TOKEN] == "ipm_new" and entry.data[CONF_URL] == URL
    assert entry.state is config_entries.ConfigEntryState.LOADED


async def test_options_choose_hosts_and_unchoosing_removes_their_entities(hass, answers, entry):
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.states.async_entity_ids("device_tracker") == []  # nothing per host until chosen
    result = await hass.config_entries.options.async_init(entry.entry_id)
    labels = [o["label"] for o in result["data_schema"].schema[CONF_HOSTS].config["options"]]
    assert labels == ["nas (10.0.10.10)", "phone (10.0.30.12)", "printer (10.0.30.13)", "tv (10.0.20.11)"]
    result = await hass.config_entries.options.async_configure(result["flow_id"], {CONF_HOSTS: ["1", "4"]})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    assert entry.options == {CONF_HOSTS: ["1", "4"]}
    assert sorted(hass.states.async_entity_ids("device_tracker")) == ["device_tracker.nas", "device_tracker.printer"]
    assert hass.states.get("sensor.nas_download_24_h")
    result = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(result["flow_id"], {CONF_HOSTS: ["4"]})
    await hass.async_block_till_done()
    assert hass.states.async_entity_ids("device_tracker") == ["device_tracker.printer"]
    entities, devices = er.async_get(hass), dr.async_get(hass)
    assert entities.async_get("sensor.nas_download_24_h") is None and entities.async_get("device_tracker.nas") is None
    assert devices.async_get_device_by_identifier((DOMAIN, f"{entry.entry_id}_1"), entry.entry_id) is None
    assert devices.async_get_device_by_identifier((DOMAIN, f"{entry.entry_id}_4"), entry.entry_id)


async def test_options_need_ip_manager_loaded(hass, answers, entry):
    answers["reply"](exc=aiohttp.ClientConnectionError())
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is config_entries.ConfigEntryState.SETUP_RETRY
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "not_loaded"
