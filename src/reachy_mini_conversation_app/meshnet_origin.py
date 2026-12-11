"""Let the app's /rpc WebSocket accept the robot's own Meshnet address as an Origin.

reachy_mini's JsonRpcServer only trusts localhost, ``*.local`` and private IPs.
Meshnet addresses (100.64.0.0/10) are not "private", so browsers opened on
``http://<robot-meshnet-ip>:7860`` are refused. The robot's campus Wi-Fi is also
in 100.64.0.0/10, so we trust only an IPv4 currently assigned to a Meshnet
interface (``REACHY_MESHNET_IFACES``, default ``nordlynx``), never the range.
``REACHY_EXTRA_TRUSTED_ORIGINS`` adds exact origins (scheme://host:port).
"""

import os
import socket
import logging
import ipaddress
from typing import Callable
from urllib.parse import urlsplit

import psutil


logger = logging.getLogger(__name__)

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_MARK = "_meshnet_origin_wrapped"


def _env_list(name: str, default: str = "") -> list[str]:
    return [p.strip() for p in os.environ.get(name, default).split(",") if p.strip()]


def _own_meshnet_ips() -> set[ipaddress.IPv4Address]:
    wanted = set(_env_list("REACHY_MESHNET_IFACES", "nordlynx"))
    ips: set[ipaddress.IPv4Address] = set()
    for name, addrs in psutil.net_if_addrs().items():
        if name not in wanted:
            continue
        for a in addrs:
            if a.family != socket.AF_INET:
                continue
            try:
                ip = ipaddress.IPv4Address(a.address)
            except ValueError:
                continue
            if ip in _CGNAT:
                ips.add(ip)
    return ips


def is_own_meshnet_origin(origin: str) -> bool:
    """Return True if origin is http(s)://<this robot's Meshnet IPv4>[:port]."""
    try:
        parts = urlsplit(origin)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return False
        host = ipaddress.IPv4Address(parts.hostname)
    except ValueError:
        return False
    if host not in _CGNAT:
        return False
    try:
        return host in _own_meshnet_ips()
    except Exception:  # interface listing must never break a connection check
        logger.debug("could not list network interfaces", exc_info=True)
        return False


def install_meshnet_origin_trust() -> None:
    """Extend reachy_mini's /rpc origin check. Idempotent; never raises."""
    try:
        from reachy_mini.apps import jsonrpc_server

        original: Callable[[str], bool] = jsonrpc_server.is_trusted_origin
    except (ImportError, AttributeError):
        logger.warning(
            "Meshnet origin trust not installed: reachy_mini.apps.jsonrpc_server.is_trusted_origin not found"
        )
        return
    if getattr(original, _MARK, False):
        return

    def wrapper(origin: str) -> bool:
        if original(origin):
            return True
        if is_own_meshnet_origin(origin) or origin in _env_list("REACHY_EXTRA_TRUSTED_ORIGINS"):
            logger.debug("/rpc origin accepted by Meshnet extension: %s", origin)
            return True
        return False

    setattr(wrapper, _MARK, True)
    wrapper.original = original  # type: ignore[attr-defined]
    jsonrpc_server.is_trusted_origin = wrapper
    logger.info(
        "Installed Meshnet origin trust for /rpc (interfaces: %s)",
        ",".join(_env_list("REACHY_MESHNET_IFACES", "nordlynx")),
    )
