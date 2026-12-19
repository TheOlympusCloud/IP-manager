"""Set up from the UI with IP Manager's URL and a read token; choose the hosts that get entities in the options."""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigEntryState,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlowWithReload,
)
from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
from yarl import URL

from .api import ApiError, AuthError, IpManagerApi
from .const import CONF_HOSTS, DOMAIN

TOKEN = TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))
USER_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_URL): TextSelector(TextSelectorConfig(type=TextSelectorType.URL)),
        vol.Required(CONF_TOKEN): TOKEN,
        vol.Required(CONF_VERIFY_SSL, default=True): bool,
    }
)


async def _check(hass: HomeAssistant, url: str, token: str, verify_ssl: bool) -> str | None:
    """The form's error, or None when the token can read IP Manager's status."""
    try:
        await IpManagerApi(async_get_clientsession(hass, verify_ssl), url, token).get("/status")
    except AuthError:
        return "invalid_auth"
    except ApiError:
        return "cannot_connect"
    return None


class IpManagerConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors = {}
        if user_input is not None:
            url = user_input[CONF_URL].strip().rstrip("/")
            self._async_abort_entries_match({CONF_URL: url})
            error = await _check(self.hass, url, user_input[CONF_TOKEN], user_input[CONF_VERIFY_SSL])
            if error is None:
                return self.async_create_entry(title=URL(url).host or url, data={**user_input, CONF_URL: url})
            errors["base"] = error
        schema = self.add_suggested_values_to_schema(USER_SCHEMA, user_input)
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        entry = self._get_reauth_entry()
        errors = {}
        if user_input is not None:
            error = await _check(self.hass, entry.data[CONF_URL], user_input[CONF_TOKEN], entry.data[CONF_VERIFY_SSL])
            if error is None:
                return self.async_update_reload_and_abort(entry, data_updates=user_input)
            errors["base"] = error
        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema({vol.Required(CONF_TOKEN): TOKEN}),
            errors=errors,
            description_placeholders={"url": entry.data[CONF_URL]},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> IpManagerOptionsFlow:
        return IpManagerOptionsFlow()


class IpManagerOptionsFlow(OptionsFlowWithReload):
    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=user_input)
        if self.config_entry.state is not ConfigEntryState.LOADED:
            return self.async_abort(reason="not_loaded")
        coordinator = self.config_entry.runtime_data
        hosts = sorted(coordinator.data.hosts.values(), key=lambda h: h["hostname"])
        options = [SelectOptionDict(value=str(h["id"]), label=f"{h['hostname']} ({h['ip']})") for h in hosts]
        chosen = [str(i) for i in coordinator.chosen()]  # without hosts deleted since, which the selector would refuse
        select = SelectSelector(SelectSelectorConfig(options=options, multiple=True))
        schema = vol.Schema({vol.Optional(CONF_HOSTS, default=chosen): select})
        return self.async_show_form(step_id="init", data_schema=schema)
