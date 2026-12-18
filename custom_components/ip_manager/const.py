"""Constants for the IP Manager integration."""

from datetime import timedelta
from logging import getLogger

DOMAIN = "ip_manager"
LOGGER = getLogger(__package__)
CONF_HOSTS = "hosts"  # option: the IDs of the hosts that get entities, as strings
SCAN_INTERVAL = timedelta(seconds=60)
