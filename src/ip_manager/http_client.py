"""HTTP for clients that send a token or a password (Proxmox, Docker, notification channels, the
router's ubus and REST APIs): never follow a redirect, and check TLS the same way everywhere."""

from __future__ import annotations

import ssl
import urllib.parse
import urllib.request


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect would send the token to another address; fail instead


def opener(context: ssl.SSLContext | None = None) -> urllib.request.OpenerDirector:
    """An opener that fails on a redirect; ``context`` checks TLS (default: the system CAs)."""
    return urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))


def tls_context(verify: bool = True, ca_file: str = "") -> ssl.SSLContext:
    """Checks the server's certificate against ``ca_file`` or the system CAs; checks nothing when not
    ``verify``. Raises OSError or ssl.SSLError when the CA file cannot be read."""
    ctx = ssl.create_default_context(cafile=ca_file or None)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def check_url(url: str, name: str, example: str) -> str | None:
    """Why ``url`` cannot be the ``name`` address (http or https, no login or query in it), or None."""
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("https", "http") or not p.hostname or p.username or p.password or p.query:
        return f"The {name} address must start with https:// (or http://), for example {example}."
    return None


def default_url(host: str, path: str = "") -> str:
    """https://<host><path>, with an IPv6 address in brackets."""
    return (f"https://[{host}]" if ":" in host else f"https://{host}") + path
