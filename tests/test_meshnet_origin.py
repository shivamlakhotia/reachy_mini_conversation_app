"""Tests for trusting the robot's own Meshnet address as a /rpc WebSocket origin."""

import socket
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from reachy_mini.apps import jsonrpc_server
from reachy_mini.daemon.app import middleware
from reachy_mini_conversation_app import meshnet_origin as mo


OWN = "http://100.92.7.82:7860"


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    """Restore the patched attribute and fake the interfaces and env."""
    original = jsonrpc_server.is_trusted_origin
    while hasattr(original, "original"):  # undo installs leaked by other tests
        original = original.original
    monkeypatch.setattr(jsonrpc_server, "is_trusted_origin", original)
    mw_original = middleware.is_trusted_origin
    while hasattr(mw_original, "original"):
        mw_original = mw_original.original
    monkeypatch.setattr(middleware, "is_trusted_origin", mw_original)
    addrs = {
        "nordlynx": [SimpleNamespace(family=socket.AF_INET, address="100.92.7.82")],
        "wlan0": [SimpleNamespace(family=socket.AF_INET, address="100.110.150.227")],
    }
    monkeypatch.setattr(mo.psutil, "net_if_addrs", lambda: addrs)
    monkeypatch.delenv("REACHY_MESHNET_IFACES", raising=False)
    monkeypatch.delenv("REACHY_EXTRA_TRUSTED_ORIGINS", raising=False)
    yield


def test_bug_documented_before_install():
    """Bug documented before install."""
    assert jsonrpc_server.is_trusted_origin(OWN) is False


def test_own_meshnet_origin_accepted():
    """Own meshnet origin accepted."""
    assert mo.is_own_meshnet_origin(OWN)
    assert mo.is_own_meshnet_origin("https://100.92.7.82:7860")


@pytest.mark.parametrize(
    "origin",
    [
        "http://100.110.150.227:7860",  # wlan0 CGNAT, not Meshnet
        "http://8.8.8.8",
        "http://100.70.1.1:7860",  # other CGNAT
        "http://100.92.7.82:8000",  # wrong port
        "http://100.92.7.82",  # port 80
        "https://100.92.7.82",  # port 443
        "http://100.92.7.82:9999",
        "ftp://100.92.7.82",
        "tauri://100.92.7.82",
        "not a url",
    ],
)
def test_other_origins_rejected(origin):
    """Other origins rejected."""
    assert not mo.is_own_meshnet_origin(origin)


def test_wlan0_trusted_only_if_not_listed_but_never_by_range(monkeypatch):
    """Wlan0 trusted only if not listed but never by range."""
    monkeypatch.setenv("REACHY_MESHNET_IFACES", "wlan0")
    assert not mo.is_own_meshnet_origin(OWN)
    assert mo.is_own_meshnet_origin("http://100.110.150.227:7860")


def test_non_cgnat_interface_ip_rejected(monkeypatch):
    """Non cgnat interface ip rejected."""
    addrs = {"nordlynx": [SimpleNamespace(family=socket.AF_INET, address="192.168.1.5")]}
    monkeypatch.setattr(mo.psutil, "net_if_addrs", lambda: addrs)
    assert not mo.is_own_meshnet_origin("http://192.168.1.5")


def test_install_keeps_original_behaviour():
    """Install keeps original behaviour."""
    mo.install_meshnet_origin_trust()
    check = jsonrpc_server.is_trusted_origin
    assert check(OWN)
    assert check("tauri://localhost")
    assert check("http://localhost:7860")
    assert not check("http://8.8.8.8")
    assert not check("http://100.110.150.227:7860")
    assert not check("http://100.70.1.1:7860")


def test_extra_origins_env(monkeypatch):
    """Extra origins env."""
    monkeypatch.setenv("REACHY_EXTRA_TRUSTED_ORIGINS", "http://example.org:1234, https://x.test")
    mo.install_meshnet_origin_trust()
    assert jsonrpc_server.is_trusted_origin("http://example.org:1234")
    assert jsonrpc_server.is_trusted_origin("https://x.test")
    assert not jsonrpc_server.is_trusted_origin("http://example.org:9999")


def test_install_idempotent():
    """Install idempotent."""
    mo.install_meshnet_origin_trust()
    first = jsonrpc_server.is_trusted_origin
    mo.install_meshnet_origin_trust()
    assert jsonrpc_server.is_trusted_origin is first


def test_install_defensive_when_attribute_missing(monkeypatch, caplog):
    """Install defensive when attribute missing."""
    monkeypatch.delattr(jsonrpc_server, "is_trusted_origin")
    with caplog.at_level("WARNING"):
        mo.install_meshnet_origin_trust()
    assert not hasattr(jsonrpc_server, "is_trusted_origin")
    assert sum(r.levelname == "WARNING" for r in caplog.records) == 1


def _client():
    app = FastAPI()
    rpc = jsonrpc_server.JsonRpcServer()
    rpc.mount(app)
    return TestClient(app)


def test_websocket_refused_before_install():
    """Websocket refused before install."""
    with pytest.raises(WebSocketDisconnect):
        with _client().websocket_connect("/rpc", headers={"origin": OWN}):
            pass


def test_websocket_accepted_after_install():
    """Websocket accepted after install."""
    mo.install_meshnet_origin_trust()
    with _client().websocket_connect("/rpc", headers={"origin": OWN}):
        pass
    with pytest.raises(WebSocketDisconnect):
        with _client().websocket_connect("/rpc", headers={"origin": "http://100.110.150.227:7860"}):
            pass


def _guarded_client():
    """Build a client the way reachy_mini's app.py does: guard middleware plus /rpc."""
    app = FastAPI()
    app.add_middleware(middleware.LocalNetworkGuardMiddleware)
    jsonrpc_server.JsonRpcServer().mount(app)
    return TestClient(app)


def test_guard_middleware_refuses_before_install():
    """Document that the guard middleware also rejects the Meshnet origin."""
    with pytest.raises(WebSocketDisconnect):
        with _guarded_client().websocket_connect("/rpc", headers={"origin": OWN, "host": "100.92.7.82:7860"}):
            pass


def test_guard_middleware_accepts_after_install():
    """Both the middleware and the JSON-RPC server must accept the own Meshnet origin."""
    mo.install_meshnet_origin_trust()
    with _guarded_client().websocket_connect("/rpc", headers={"origin": OWN, "host": "100.92.7.82:7860"}):
        pass
    with pytest.raises(WebSocketDisconnect):
        with _guarded_client().websocket_connect(
            "/rpc", headers={"origin": "http://100.110.150.227:7860", "host": "100.92.7.82:7860"}
        ):
            pass


def test_install_idempotent_in_middleware():
    """Installing twice does not re-wrap the middleware check."""
    mo.install_meshnet_origin_trust()
    first = middleware.is_trusted_origin
    mo.install_meshnet_origin_trust()
    assert middleware.is_trusted_origin is first


def test_ports_env_and_invalid_entries(monkeypatch):
    """REACHY_MESHNET_ORIGIN_PORTS overrides the default; bad entries are ignored."""
    monkeypatch.setenv("REACHY_MESHNET_ORIGIN_PORTS", "8000, abc, 99999")
    assert mo.is_own_meshnet_origin("http://100.92.7.82:8000")
    assert not mo.is_own_meshnet_origin(OWN)
    monkeypatch.setenv("REACHY_MESHNET_ORIGIN_PORTS", "80,443")
    assert mo.is_own_meshnet_origin("http://100.92.7.82")
    assert mo.is_own_meshnet_origin("https://100.92.7.82")


def test_guard_middleware_refuses_other_port():
    """The guard middleware still refuses the own Meshnet IP on another port."""
    mo.install_meshnet_origin_trust()
    with pytest.raises(WebSocketDisconnect):
        with _guarded_client().websocket_connect(
            "/rpc", headers={"origin": "http://100.92.7.82:8000", "host": "100.92.7.82:7860"}
        ):
            pass
