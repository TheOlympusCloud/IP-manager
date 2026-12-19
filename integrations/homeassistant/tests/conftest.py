"""IP Manager answers from AiohttpClientMocker: no network."""

import copy

import pytest
from homeassistant.const import CONF_TOKEN, CONF_URL, CONF_VERIFY_SSL
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.ip_manager.const import CONF_HOSTS, DOMAIN

URL = "http://ipam.test"
TOKEN = "ipm_" + "a" * 43
STATUS = {"down": 1, "inbox": 2, "sync": {"router": True, "pending": 1, "last": None}}


def host(id_, hostname, ip, mac, online=False, up=None):
    return {"id": id_, "hostname": hostname, "ip": ip, "mac": mac, "online": online, "up": up}


HOSTS = {
    "hosts": [
        host(1, "nas", "10.0.10.10", "aa:bb:cc:00:00:10", up=True),
        host(2, "tv", "10.0.20.11", "aa:bb:cc:00:00:11", online=True, up=False),
        host(3, "phone", "10.0.30.12", "aa:bb:cc:00:00:12", online=True),
        host(4, "printer", "10.0.30.13", None),
    ]
}
TRAFFIC = {
    "enabled": True,
    "wan": {"rx": 134217728000, "tx": 40478597120},
    "hosts": [{"id": 1, "hostname": "nas", "rx": 2_000_000_000, "tx": 500_000_000}],
}


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    return


@pytest.fixture
def answers(aioclient_mock):
    """What IP Manager answers; change it and call ``reply()`` to apply."""
    data = {"status": copy.deepcopy(STATUS), "hosts": copy.deepcopy(HOSTS), "traffic": copy.deepcopy(TRAFFIC)}

    def reply(code=200, exc=None):
        aioclient_mock.clear_requests()
        for path, key in (("/status", "status"), ("/hosts", "hosts"), ("/traffic?range=24h", "traffic")):
            aioclient_mock.get(f"{URL}/api/v1{path}", json=data[key], status=code, exc=exc)

    data["reply"] = reply
    reply()
    return data


@pytest.fixture
def entry(hass):
    e = MockConfigEntry(
        domain=DOMAIN,
        title="ipam.test",
        data={CONF_URL: URL, CONF_TOKEN: TOKEN, CONF_VERIFY_SSL: True},
        options={CONF_HOSTS: []},
    )
    e.add_to_hass(hass)
    return e
