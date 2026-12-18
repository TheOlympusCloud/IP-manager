"""HTTP for clients that send a token (Proxmox, notification channels): never follow a redirect."""

from __future__ import annotations

import ssl
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect would send the token to another address; fail instead


def opener(context: ssl.SSLContext | None = None) -> urllib.request.OpenerDirector:
    """An opener that fails on a redirect; ``context`` checks TLS (default: the system CAs)."""
    return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))
