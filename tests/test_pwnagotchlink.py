"""Focused regression tests for the PwnagotchLink plugin hardening changes.

The real plugin imports Pwnagotchi and is loaded by its plugin system. These
tests provide a tiny stand-in package, then exercise the actual Flask/WTF CSRF
integration and HTTP handlers so behavior matches a Pwnagotchi web request.
"""

import builtins
import hashlib
import hmac
import importlib.util
import json
import os
import secrets
import stat
import sys
import time
import types
from pathlib import Path
from unittest import mock

import pytest
from flask import Flask, Response, request
from flask_wtf.csrf import CSRFProtect


PLUGIN_PATH = Path(__file__).resolve().parents[1] / "pwnagotchlink.py"


def _load_plugin_module():
    if "pwnagotchi" not in sys.modules:
        pwnagotchi = types.ModuleType("pwnagotchi")
        pwnagotchi.__version__ = "2.9.5.8"
        pwnagotchi.__path__ = []
        plugins = types.ModuleType("pwnagotchi.plugins")

        class Plugin:
            pass

        plugins.Plugin = Plugin
        plugins.loaded = {}
        plugins.database = {}
        pwnagotchi.plugins = plugins
        sys.modules["pwnagotchi"] = pwnagotchi
        sys.modules["pwnagotchi.plugins"] = plugins

    spec = importlib.util.spec_from_file_location("pwnagotchlink_under_test", PLUGIN_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULE = _load_plugin_module()


@pytest.fixture
def plugin(tmp_path, monkeypatch):
    identity = tmp_path / "pwnagotchlink.identity.json"
    sync_db = tmp_path / "pwnagotchlink.sync.sqlite3"
    handshakes = tmp_path / "handshakes"
    handshakes.mkdir()
    config = tmp_path / "config.toml"
    config.write_text("[main]\n[main.plugins.pwnagotchlink]\n", encoding="utf-8")

    plugin_class = MODULE.PwnagotchLink
    monkeypatch.setattr(plugin_class, "IDENTITY_PATH", str(identity))
    monkeypatch.setattr(plugin_class, "SYNC_DB_PATH", str(sync_db))
    monkeypatch.setattr(plugin_class, "PWNAGOTCHI_CONFIG_PATHS",
                        (str(config), str(tmp_path / "plugin-config.toml")))

    instance = plugin_class()
    instance.options = {
        "allow_pwnagotchlink_pairing": True,
        "local_mode": True,
        "handshakes_dir": str(handshakes),
    }
    instance._test_handshakes_dir = handshakes
    instance._get_or_create_device_id()
    return instance


@pytest.fixture
def app(plugin):
    application = Flask(__name__)
    application.config.update(SECRET_KEY="test-secret", WTF_CSRF_ENABLED=True)
    CSRFProtect(application)

    @application.route("/plugins/pwnagotchlink/", defaults={"subpath": ""}, methods=["GET", "POST"])
    @application.route("/plugins/pwnagotchlink/<path:subpath>", methods=["GET", "POST"])
    def plugin_route(subpath):
        return plugin.on_webhook(subpath, request)

    return application


def test_pair_requires_global_flask_csrf_and_version_series(app):
    client = app.test_client()
    token = client.get("/plugins/pwnagotchlink/csrf-token").get_json()["csrf_token"]

    missing_csrf = client.post("/plugins/pwnagotchlink/pair", json={"app_version": "0.1.0"})
    assert missing_csrf.status_code == 400
    assert missing_csrf.is_json is False

    for version in ("0.2.0", "1.0.0", "", None, "banana"):
        payload = {} if version is None else {"app_version": version}
        response = client.post(
            "/plugins/pwnagotchlink/pair",
            json=payload,
            headers={"X-CSRFToken": token},
        )
        assert response.status_code == 400, version
        body = response.get_json()
        assert body["error"] == "unsupported_app_version"
        assert body["required_app_series"] == "0.1"

    accepted = client.post(
        "/plugins/pwnagotchlink/pair",
        json={"app_version": "0.1.0", "client_id": "phone-test"},
        headers={"X-CSRFToken": token},
    )
    assert accepted.status_code == 200
    body = accepted.get_json()
    assert body["ok"] is True
    assert body["plugin_version"] == "0.1.0-test.1"
    assert len(body["auth_token"]) == 64


@pytest.mark.parametrize(
    ("version", "expected"),
    (
        ("0.1.0", True),
        ("v0.1.0-test.2", True),
        ("0.1", True),
        ("0.1.0 (42)", True),
        ("0.1.1-test.2", True),
        ("0.0.9", False),
        ("1.0.0", False),
        ("0.10.0", False),
        ("", False),
        (None, False),
        ("0.1.0.0", False),
        ("0.1abc", False),
    ),
)
def test_supported_pair_version_matches_major_minor(plugin, version, expected):
    assert plugin._is_supported_pair_version(version) is expected


def test_clock_challenge_capacity_evicts_oldest_instead_of_blocking(app, plugin):
    client = app.test_client()
    challenges = []
    for _ in range(plugin.CLOCK_CHALLENGE_LIMIT + 3):
        response = client.get("/plugins/pwnagotchlink/clock/challenge")
        assert response.status_code == 200
        body = response.get_json()
        assert body["ok"] is True
        challenges.append(body["challenge"])

    assert len(plugin._clock_challenges) == plugin.CLOCK_CHALLENGE_LIMIT
    assert challenges[0] not in plugin._clock_challenges
    assert challenges[-1] in plugin._clock_challenges


def test_unexpected_public_error_does_not_leak_internal_details(app, plugin, monkeypatch):
    def explode():
        raise RuntimeError("top-secret-internal-path")

    monkeypatch.setattr(plugin, "_cached_internet_access", explode)
    response = app.test_client().get("/plugins/pwnagotchlink/ping-www")
    assert response.status_code == 500
    body = response.get_json()
    assert body["error"] == "internal_webhook_error"
    assert body["message"] == "The request could not be completed."
    assert "top-secret-internal-path" not in response.get_data(as_text=True)


def test_missing_log_download_does_not_expose_path(app, plugin, tmp_path, monkeypatch):
    missing = tmp_path / "secret-server-dir" / "pwnagotchi.log"
    monkeypatch.setattr(plugin, "_get_log_file_path", lambda: str(missing))
    with app.test_request_context("/plugins/pwnagotchlink/logs/download", method="GET"):
        response, status = plugin._handle_download_log(request)
    assert status == 404
    body = response.get_json()
    assert body["error"] == "log_not_found"
    assert "path" not in body
    assert "secret-server-dir" not in json.dumps(body)


def test_live_stream_subscriber_cap_and_release(app, plugin):
    plugin.SSE_MAX_SUBSCRIBERS = 2
    first = plugin._add_subscriber()
    second = plugin._add_subscriber()
    assert first[0] is not None and second[0] is not None

    with app.test_request_context("/plugins/pwnagotchlink/stream", method="GET"):
        response, status = plugin._stream_response()
    assert status == 429
    assert response.get_json()["error"] == "too_many_streams"
    assert plugin._add_subscriber() == (None, None)

    plugin._remove_subscriber(first[0])
    third = plugin._add_subscriber()
    assert third[0] is not None
    plugin._remove_subscriber(second[0])
    plugin._remove_subscriber(third[0])


def test_uniterated_stream_response_releases_subscriber_slot(app, plugin):
    plugin.SSE_MAX_SUBSCRIBERS = 1
    with app.test_request_context("/plugins/pwnagotchlink/stream", method="GET"):
        response = plugin._stream_response()
    assert isinstance(response, Response)
    assert len(plugin._subscribers) == 1

    # HEAD requests and early disconnects close the response without ever
    # iterating the generator, so body-finally cleanup alone is not enough.
    response.close()
    assert plugin._subscribers == {}

    with app.test_request_context("/plugins/pwnagotchlink/stream", method="GET"):
        second = plugin._stream_response()
    assert isinstance(second, Response)
    second.close()
    assert plugin._subscribers == {}


def _signed_empty_request_headers(plugin, method, path):
    token = plugin._get_registered_auth_token()
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    payload = "\n".join((
        method,
        path,
        "[]",
        hashlib.sha256(b"").hexdigest(),
        timestamp,
        nonce,
    ))
    signature = hmac.new(token.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        "X-PwnagotchLink-Timestamp": timestamp,
        "X-PwnagotchLink-Nonce": nonce,
        "X-PwnagotchLink-Signature": signature,
    }


def test_head_stream_request_releases_subscriber_slot(app, plugin):
    plugin.SSE_MAX_SUBSCRIBERS = 1
    plugin._write_pairing_state("a" * 64, "client", "test", "0.1.0")
    client = app.test_client()
    path = "/plugins/pwnagotchlink/stream"
    headers = _signed_empty_request_headers(plugin, "HEAD", path)

    response = client.head(path, headers=headers)
    assert response.status_code == 200
    response.close()
    assert plugin._subscribers == {}

    with app.test_request_context(path, method="GET"):
        follow_up = plugin._stream_response()
    assert isinstance(follow_up, Response)
    follow_up.close()
    assert plugin._subscribers == {}


def test_log_stream_cap_and_release(app, plugin, tmp_path, monkeypatch):
    log_path = tmp_path / "pwnagotchi.log"
    log_path.write_text("one\ntwo\n", encoding="utf-8")
    monkeypatch.setattr(plugin, "_get_log_file_path", lambda: str(log_path))
    plugin.SSE_MAX_LOG_STREAMS = 1

    with app.test_request_context("/plugins/pwnagotchlink/logs", method="GET"):
        first = plugin._logs_stream_response(request)
    assert isinstance(first, Response)

    with app.test_request_context("/plugins/pwnagotchlink/logs", method="GET"):
        blocked, status = plugin._logs_stream_response(request)
    assert status == 429
    assert blocked.get_json()["error"] == "too_many_log_streams"

    first.close()
    with app.test_request_context("/plugins/pwnagotchlink/logs", method="GET"):
        second = plugin._logs_stream_response(request)
    assert isinstance(second, Response)
    second.close()


def test_handshake_meta_is_written_atomically(plugin, monkeypatch):
    capture = plugin._test_handshakes_dir / "test_capture.pcap"
    capture.write_bytes(b"capture")
    plugin._write_handshake_meta(str(capture), None, None)
    meta_path = plugin._meta_path_for_pcap(str(capture))
    first = json.loads(Path(meta_path).read_text(encoding="utf-8"))
    assert first["filename"] == capture.name
    assert stat.S_IMODE(os.stat(meta_path).st_mode) == 0o600

    os.chmod(meta_path, 0o640)
    plugin._write_handshake_meta(str(capture), None, None)
    assert stat.S_IMODE(os.stat(meta_path).st_mode) == 0o640

    old_text = Path(meta_path).read_text(encoding="utf-8")

    def fail_replace(source, target):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", fail_replace)
    plugin._write_handshake_meta(str(capture), None, None)
    assert Path(meta_path).read_text(encoding="utf-8") == old_text

    leftovers = [entry.name for entry in plugin._test_handshakes_dir.iterdir()
                 if entry.name.startswith(".pwnagotchlink-meta-")]
    assert leftovers == []


def test_cpu_model_prefers_raspberry_pi_board_name(plugin):
    pi_cpuinfo = (
        "processor\t: 0\n"
        "model name\t: ARMv7 Processor rev 4 (v7l)\n"
        "BogoMIPS\t: 38.40\n"
        "Hardware\t: BCM2835\n"
        "Model\t\t: Raspberry Pi 4 Model B Rev 1.5\n"
    )
    with mock.patch.object(builtins, "open", mock.mock_open(read_data=pi_cpuinfo)):
        assert plugin._get_cpu_model() == "Raspberry Pi 4 Model B Rev 1.5"

    x86_cpuinfo = (
        "processor\t: 0\n"
        "model name\t: Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz\n"
    )
    with mock.patch.object(builtins, "open", mock.mock_open(read_data=x86_cpuinfo)):
        assert plugin._get_cpu_model() == "Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz"

    legacy_cpuinfo = "processor\t: 0\nHardware\t: BCM2711\n"
    with mock.patch.object(builtins, "open", mock.mock_open(read_data=legacy_cpuinfo)):
        assert plugin._get_cpu_model() == "BCM2711"
