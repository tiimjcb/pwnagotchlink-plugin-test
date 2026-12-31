import ast
import base64
import copy
import fcntl
import hashlib
import hmac
import json
import logging
import math
import os
import queue
import re
import secrets
import shutil
import socket
import sqlite3
import stat
import struct
import subprocess
import tempfile
import threading
import time
import uuid
from collections import OrderedDict, deque
from contextlib import closing
from datetime import datetime
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote
from urllib.request import Request, urlopen

import pwnagotchi
import pwnagotchi.plugins as plugins
import tomlkit
from flask import Response, jsonify, send_file, stream_with_context


MIN_PWNAGOTCHI_VERSION = "2.9.5.8"


def _read_pwnagotchi_version():
    version = getattr(pwnagotchi, "__version__", None)
    if version:
        return str(version).strip()
    for path in ("/etc/pwnagotchi/version", "/usr/local/share/pwnagotchi/version"):
        try:
            with open(path, encoding="utf-8") as source:
                version = source.read(128).strip()
            if version:
                return version
        except (OSError, UnicodeError):
            continue
    return None


def _supports_pwnagotchi(version):
    # Compare numeric components (e.g. .10 is newer than .8), not strings.
    match = re.fullmatch(r"[vV]?([0-9]{1,9}(?:\.[0-9]{1,9}){1,3})(?:\+[0-9A-Za-z.-]+)?", version or "")
    if not match:
        return False
    current = tuple(map(int, match.group(1).split(".")))
    minimum = tuple(map(int, MIN_PWNAGOTCHI_VERSION.split(".")))
    return current + (0,) * (len(minimum) - len(current)) >= minimum


_HOST_VERSION = _read_pwnagotchi_version()
_HOST_SUPPORTED = _supports_pwnagotchi(_HOST_VERSION)
if not _HOST_SUPPORTED:
    logging.warning("[pwnagotchlink] plugin disabled: requires Pwnagotchi >= %s, detected %r",
                    MIN_PWNAGOTCHI_VERSION, _HOST_VERSION or "unknown")


# Plugin.__init_subclass__ creates and registers the instance before on_loaded.
# On unsupported hosts do not invoke the loader or register any callback.
class PwnagotchLink(plugins.Plugin if _HOST_SUPPORTED else object):
    __author__ = "tiimjcb"
    __version__ = "0.1.1-test.2"
    __license__ = "MIT"
    __description__ = "Companion API with typed SSE stream for PwnagotchLink iOS app"

    csrf_exempt = True

    SSE_KEEPALIVE_INTERVAL = 20.0
    SSE_SYSTEM_METRICS_INTERVAL = 10.0
    LOG_STREAM_EMIT_INTERVAL = 0.4
    LOG_STREAM_MAX_PENDING_LINES = 256
    LOG_LINE_MAX_BYTES = 16 * 1024
    LOG_READ_MAX_BYTES = 64 * 1024
    LOG_SNAPSHOT_MAX_BYTES = 512 * 1024
    BACKEND_RESPONSE_MAX_BYTES = 1024 * 1024
    LOG_STREAM_POLL_INTERVAL = 0.1
    SUBSCRIBER_QUEUE_SIZE = 64
    RESTART_DELAY = 1.5
    HANDSHAKE_EVENT_DELAY = 1.0
    HANDSHAKE_EVENT_RETRY_ATTEMPTS = 3
    SYSTEM_METRICS_EVENT = "system_metrics_update"
    LOG_DOWNLOAD_MAX_BYTES = 256 * 1024
    LOGS_DEFAULT_TAIL_LINES = 300
    LOGS_MAX_TAIL_LINES = 1000
    AUTH_SCHEME = "hmac-sha256"
    AUTH_HEADER_TIMESTAMP = "X-PwnagotchLink-Timestamp"
    AUTH_HEADER_NONCE = "X-PwnagotchLink-Nonce"
    AUTH_HEADER_SIGNATURE = "X-PwnagotchLink-Signature"
    DEFAULT_AUTH_MAX_SKEW_SECONDS = 90
    CLOCK_CHALLENGE_LIMIT = 64
    SSE_MAX_SUBSCRIBERS = 4
    SSE_MAX_LOG_STREAMS = 2
    MUTATION_ROUTES = frozenset((
        "pair", "register", "register-temp-code", "clock/sync", "gps/phone", "config/save", "plugins/config/save",
        "plugins/toggle", "plugin-toggle", "plugins/config/set", "plugins/config/add", "plugins/config/delete",
        "handshakes/delete", "handshake/add-gps", "handshakes/add-gps", "handshake/set-location",
        "live-activity/start", "live-activity/stop",
        "backend/forget-token", "update",
        "restart", "reboot", "shutdown", "reset-rpizero2-wifi", "disable-pairing-mode", "disable-pwnagotchi-pairing",
    ))
    RELEASE_CHANNEL = "preprod"
    # Legacy installers validate this metadata before installing the bridge.
    # Subsequent downloads use the common repository in _install_update.
    UPDATE_REPOSITORY = "tiimjcb/pwnagotchlink-plugin-test"
    UPDATE_MAX_BYTES = 2 * 1024 * 1024
    UPDATE_TIMEOUT = 15
    REGISTER_MIN_APP_MAJOR = 0
    BACKEND_BASE_URL = "https://api-preprod.pwnagotch.link"
    BACKEND_HTTP_TIMEOUT = 10
    BACKEND_HANDSHAKE_ATTEMPTS = 3
    BACKEND_HANDSHAKE_RETRY_DELAY = 1.0
    LIVE_ACTIVITY_HEARTBEAT_INTERVAL = 20.0
    SYSTEM_COMMAND_TIMEOUT = 3.0
    NETWORK_INFORMATION_CACHE_SECONDS = 2.0
    INTERNET_PROBE_INTERVAL = 10.0

    ACTIVITY_SCANNING = "scanning"
    ACTIVITY_WAITING = "waiting"
    ACTIVITY_SLEEPING = "sleeping"
    ACTIVITY_ASSOCIATING = "associating"
    ACTIVITY_DEAUTHING = "deauthing"
    ACTIVITY_HANDSHAKE = "handshake"

    AWAKE_FACE = "(◕‿‿◕)"

    META_SUFFIX = ".meta.pwnagotchlink.json"
    GPS_SUFFIX = ".gps.json"
    LINK_GPS_SUFFIX = ".gps.pwnagotchlink.json"
    PHONE_GPS_MAX_AGE = 90.0
    PHONE_GPS_MAX_ACCURACY = 50.0
    PHONE_GPS_FUTURE_TOLERANCE = 5.0
    PHONE_GPS_HISTORY_SIZE = 32
    CAPTURE_EXTENSIONS = (".pcap", ".pcapng")
    CAPTURE_ANALYSIS_MAX_BYTES = 8 * 1024 * 1024
    CAPTURE_ANALYSIS_MAX_BLOCKS = 100000
    CAPTURE_METADATA_CACHE_SIZE = 256
    DEFAULT_HANDSHAKES_DIRS = (
        "/etc/pwnagotchi/handshakes",
        "/home/pi/handshakes",
        "/root/handshakes",
    )
    IDENTITY_PATH = "/etc/pwnagotchi/pwnagotchlink.identity.json"
    SYNC_DB_PATH = "/etc/pwnagotchi/pwnagotchlink.sync.sqlite3"
    HANDSHAKE_CHANGES_DEFAULT_LIMIT = 200
    HANDSHAKE_CHANGES_MAX_LIMIT = 500
    HANDSHAKE_CHANGES_RETENTION = 10000
    HANDSHAKE_RECONCILE_INTERVAL = 30
    PWNAGOTCHI_CONFIG_PATHS = (
        "/etc/pwnagotchi/config.toml",
        os.path.join(os.path.dirname(__file__), "config.toml"),
    )

    _STATUS_TRIGGER_FIELDS = (
        "face",
        "message",
        "battery",
        "battery_plugged",
    )
    _IGNORED_STATUS_PLACEHOLDERS = frozenset((
        (AWAKE_FACE, ""),
        (AWAKE_FACE, "..."),
    ))

    def __init__(self):
        """Initialize runtime state used by HTTP handlers, SSE, and callbacks."""
        if not _HOST_SUPPORTED:
            raise RuntimeError("Unsupported Pwnagotchi version")
        self._update_lock = threading.Lock()
        self._update_job_lock = threading.Lock()
        self._update_jobs = {}
        self._network_information_lock = threading.Lock()
        self._configuration_catalogue = None
        self._network_information_cache = None
        self._network_information_at = 0.0
        self._hardware_information_lock = threading.Lock()
        self._hardware_information_cache = None
        self._hardware_information_at = 0.0
        self._internet_lock = threading.Lock()
        self._internet_result = None
        self._internet_checked_at = 0.0
        self._internet_probe_running = False
        self._lock = threading.RLock()
        self._handshake_sync_lock = threading.RLock()
        self._handshake_snapshots = {}
        self._handshake_snapshot_job = None
        self._handshake_reconcile_lock = threading.Lock()
        self._sync_store_init_lock = threading.RLock()
        self._potfile_cache_lock = threading.RLock()
        self._handshake_shutdown = threading.Event()
        self._backend_handshake_running = False
        self._backend_handshake_pending = None
        self._capture_metadata_lock = threading.RLock()
        self._handshake_reconcile_running = False
        self._next_handshake_reconcile_at = 0.0

        self._gps_lock = threading.Lock()
        self._gps_stream_sample_at = 0.0
        self._gps_stream_snapshot = None
        self._gps_report = None
        self._gps_received_at = None
        self._phone_gps_history = deque(maxlen=self.PHONE_GPS_HISTORY_SIZE)
        self._handshake_gps_lock = threading.RLock()
        self._agent = None
        self._ui = None

        self._session_id = self._now_ts()
        self._session_handshakes = 0
        self._session_capture_names = {}
        self._latest_handshake = None

        self.live_activity_session_id = None
        self.live_activity_started_at = None
        self.live_activity_session_count = 0
        self.live_activity_enabled = False
        self._live_activity_stop_event = None
        self._live_activity_heartbeat_thread = None
        self._live_activity_boot_resume_thread = None
        self._live_activity_boot_resume_armed = True
        self._live_activity_boot_resume_attempted = False
        self._live_activity_boot_resume_stop_event = threading.Event()

        self._subscribers = {}
        self._next_subscriber_id = 1
        self._log_stream_count = 0
        self._handshake_event_timers = set()

        self._last_ui_state = None
        self._activity = self.ACTIVITY_SCANNING

        self._battery_monitor_thread = None
        self._battery_monitor_stop = threading.Event()
        self._last_backend_battery = None

        self._pisugar = None

        self._device_id = None
        self._auth_token = None
        self._recent_nonces = {}
        self._clock_challenges = {}
        self._potfile_cache_fingerprint = None
        self._potfile_cache_bssids = None
        self._sync_store_initialized_path = None
        self._handshake_count_fingerprint = None
        self._handshake_count_cache = None
        self._capture_metadata_cache = OrderedDict()

    # -------------------------------------------------------------------------
    # LIFECYCLE
    # -------------------------------------------------------------------------

    def on_loaded(self):
        """Prepare persistent identity data when the plugin is loaded."""
        self._get_or_create_device_id()
        try:
            self._initialize_handshake_sync_store()
        except Exception:
            logging.exception("[pwnagotchlink] sync index unavailable at startup; live capture delivery remains enabled")
        self._log_pairing_mode_warning_if_needed()
        logging.info("[pwnagotchlink] plugin loaded (session=%s)", self._session_id)

    def on_ready(self, agent):
        """Attach the running agent and initialize optional hardware integrations."""
        self._agent = agent
        self._init_pisugar()
        self._start_battery_monitor()
        self._set_activity(self.ACTIVITY_SCANNING)
        self._arm_live_activity_boot_resume()
        connected = self._has_internet_access()
        with self._internet_lock:
            self._internet_result = connected
            self._internet_checked_at = time.monotonic()
        if connected:
            self._trigger_live_activity_boot_resume("ready with internet")
        logging.info(
            "[pwnagotchlink] agent ready (handshakes_dir=%s)",
            self._get_handshakes_dir(),
        )

    def on_unload(self, ui):
        """Tear down SSE subscribers before the plugin is unloaded."""
        logging.info("[pwnagotchlink] plugin unloading")
        self._handshake_shutdown.set()
        self._battery_monitor_stop.set()
        self._ui = ui

        self._live_activity_boot_resume_stop_event.set()
        self._forget_live_activity_state("plugin unload")

        with self._lock:
            subscribers = list(self._subscribers.items())
            self._subscribers.clear()
            handshake_timers = list(self._handshake_event_timers)
            self._handshake_event_timers.clear()
            self._backend_handshake_pending = None

        for timer in handshake_timers:
            try:
                timer.cancel()
            except Exception:
                pass

        for _, subscriber_queue in subscribers:
            self._safe_queue_put(subscriber_queue, None)

        logging.info("[pwnagotchlink] plugin unloaded")

    def on_ui_update(self, ui):
        """Store the latest UI handle and publish visible status changes."""
        self._ui = ui
        self._publish_status_update_if_changed()

    def on_internet_available(self, agent):
        """Resume backend Live Activity once after the first post-boot internet connection."""
        self._agent = agent
        self._trigger_live_activity_boot_resume("internet available")

    def on_internet_connection(self, agent):
        """Compatibility alias for forks that expose an internet-connection callback."""
        self.on_internet_available(agent)

    def on_internet_connected(self, agent):
        """Compatibility alias for forks that expose an internet-connected callback."""
        self.on_internet_available(agent)

    # -------------------------------------------------------------------------
    # ACTIVITY CALLBACKS
    # -------------------------------------------------------------------------

    def on_wait(self, agent, t):
        """Mark the device activity as waiting."""
        self._set_activity(self.ACTIVITY_WAITING)

    def on_sleep(self, agent, t):
        """Mark the device activity as sleeping."""
        self._set_activity(self.ACTIVITY_SLEEPING)

    def on_association(self, agent, access_point):
        """Mark the device activity as associating with an access point."""
        self._set_activity(self.ACTIVITY_ASSOCIATING)

    def on_deauthentication(self, agent, access_point, client_station):
        """Mark the device activity as deauthing a client."""
        self._set_activity(self.ACTIVITY_DEAUTHING)

    def on_handshake(self, agent, filename, access_point, client_station):
        """Persist handshake metadata and notify SSE subscribers about the new capture."""
        latest_handshake = self._format_access_point_name(access_point)
        filename_only = os.path.basename(str(filename or ""))
        capture_path = os.path.join(self._get_handshakes_dir(), filename_only)
        fingerprint = self._path_fingerprint(capture_path) or {}
        identity = (fingerprint.get("device"), fingerprint.get("inode")) if fingerprint else None
        capture_token = uuid.uuid4().hex

        with self._lock:
            previous = self._session_capture_names.get(filename_only)
            if previous is not None and previous[2] == fingerprint:
                logging.info("[pwnagotchlink] on_handshake ignored filename=%s reason=unchanged_capture", filename_only)
                return
            self._session_capture_names[filename_only] = (identity, capture_token, fingerprint)
            self._session_handshakes += 1
            session_count = self._session_handshakes
            self._latest_handshake = latest_handshake
            if self.live_activity_enabled:
                self.live_activity_session_count = session_count

        logging.info("[pwnagotchlink] on_handshake accepted filename=%s recapture=%s session_count=%d",
                     filename_only, previous is not None, session_count)
        self._set_activity(self.ACTIVITY_HANDSHAKE)

        with self._handshake_gps_lock:
            if not self._capture_delivery_is_current(filename_only, capture_token):
                return
            try:
                self._write_handshake_meta(filename, access_point, client_station)
            except Exception:
                logging.exception("[pwnagotchlink] failed writing handshake meta for %s", filename)

            try:
                self._attach_cached_handshake_gps(filename)
            except Exception:
                logging.exception("[pwnagotchlink] failed attaching cached GPS for %s", filename)

        self._publish_handshake_event(session_count, filename_only, latest_handshake, capture_token=capture_token)

    def on_channel_hop(self, agent, channel):
        """Reset the activity state to scanning on channel changes."""
        self._set_activity(self.ACTIVITY_SCANNING)

    def on_wifi_update(self, agent, access_points):
        """Keep scanning as the default activity outside explicit transitional states."""
        with self._lock:
            if self._activity not in (
                    self.ACTIVITY_WAITING,
                    self.ACTIVITY_SLEEPING,
                    self.ACTIVITY_ASSOCIATING,
                    self.ACTIVITY_DEAUTHING,
                    self.ACTIVITY_HANDSHAKE,
            ):
                self._activity = self.ACTIVITY_SCANNING

    def _set_activity(self, activity):
        """Update the current activity in a thread-safe way."""
        with self._lock:
            self._activity = activity

    def _capture_delivery_is_current(self, filename, token, release=False, fingerprint=None):
        """Invalidate delayed delivery when a capture is deleted or replaced."""
        if self._handshake_shutdown.is_set():
            return False
        if token is None:
            return True
        with self._lock:
            current = self._session_capture_names.get(filename)
            if current is None or current[1] != token:
                return False
            if fingerprint is not None:
                identity = (fingerprint.get("device"), fingerprint.get("inode"))
                if current[0] is not None and current[0] != identity:
                    release = True
                else:
                    # A file absent at callback time acquires its first usable version here.
                    self._session_capture_names[filename] = (identity, token, current[2] or fingerprint)
            if release:
                self._session_capture_names.pop(filename, None)
                return False
            return True

    def _publish_handshake_event(self, session_count, filename, access_point_name, attempt=1, wait=True, capture_token=None):
        """Wait for a readable capture, then broadcast the new handshake SSE event."""
        if not self._capture_delivery_is_current(filename, capture_token):
            return
        delay = max(0.0, float(self.HANDSHAKE_EVENT_DELAY))
        if wait and delay > 0.0:
            timer = None

            def publish_after_delay():
                try:
                    self._publish_handshake_event(
                        session_count,
                        filename,
                        access_point_name,
                        attempt,
                        wait=False,
                        capture_token=capture_token,
                    )
                finally:
                    with self._lock:
                        self._handshake_event_timers.discard(timer)

            timer = threading.Timer(delay, publish_after_delay)
            timer.daemon = True

            with self._lock:
                self._handshake_event_timers.add(timer)

            timer.start()
            return

        # This runs in a timer thread, without Flask's application context.
        # HTTP lookup helpers create jsonify errors for missing files and must not run here.
        handshake = None
        try:
            if (filename == os.path.basename(filename)
                    and "\\" not in filename and "\x00" not in filename
                    and filename.endswith(self.CAPTURE_EXTENSIONS)):
                capture_path = os.path.join(self._get_handshakes_dir(), filename)
                # Live capture delivery must not wait for the sync database or potfile scan.
                handshake = self._build_handshake_entry(capture_path, set(self._potfile_cache_bssids or ()))
        except FileNotFoundError:
            pass  # The capture can still be appearing or have been removed by another plugin.
        except Exception:
            logging.exception("[pwnagotchlink] failed preparing new_handshake for %s", filename)
        if handshake is None:
            if attempt < self.HANDSHAKE_EVENT_RETRY_ATTEMPTS:
                logging.info(
                    "[pwnagotchlink] handshake %s not ready for SSE on attempt %s/%s; retrying in %.1fs",
                    filename,
                    attempt,
                    self.HANDSHAKE_EVENT_RETRY_ATTEMPTS,
                    float(self.HANDSHAKE_EVENT_DELAY),
                )
                self._publish_handshake_event(
                    session_count,
                    filename,
                    access_point_name,
                    attempt + 1,
                    capture_token=capture_token,
                )
                return

            logging.warning(
                "[pwnagotchlink] giving up SSE new_handshake for %s after %s attempt(s)",
                filename,
                attempt,
            )
            self._capture_delivery_is_current(filename, capture_token, release=True)
            return

        fingerprint = self._path_fingerprint(capture_path) or {}
        if not fingerprint:
            self._capture_delivery_is_current(filename, capture_token, release=True)
            return
        if not self._capture_delivery_is_current(filename, capture_token, fingerprint=fingerprint):
            return

        with self._lock:
            subscriber_count = len(self._subscribers)
        logging.info(
            "[pwnagotchlink] broadcasting new_handshake for %s (session_count=%s attempt=%s gps=%s subscribers=%d)",
            filename,
            session_count,
            attempt,
            (handshake.get("gps") or {}).get("source") or ("available" if handshake.get("gps") else "none"),
            subscriber_count,
        )
        self._broadcast_event(
            "new_handshake",
            {
                "handshakes_session": session_count,
                "handshake": handshake,
            },
        )
        try:
            # An iPhone can add GPS as soon as it receives the SSE. Re-read under
            # the writer lock so this older snapshot never replaces that update.
            with self._handshake_sync_lock:
                current = self._build_handshake_entry(capture_path, set(self._potfile_cache_bssids or ()), analyze_capture=False)
                self._record_handshake_upsert(current)
        except FileNotFoundError:
            pass
        except Exception:
            # A sync-index failure must not suppress live capture delivery or backend notification.
            logging.exception("[pwnagotchlink] failed indexing new_handshake for %s", filename)
        self._queue_backend_handshake(handshake)

    # -------------------------------------------------------------------------
    # WEBHOOKS
    # -------------------------------------------------------------------------

    def on_webhook(self, path, request):
        """Route incoming webhook requests to the matching API handler."""
        try:
            clean_path = path.lstrip("/") if path else ""
            if clean_path == "" or clean_path == "ping":
                face, _ = self._read_ui_values("face", "status")
                return self._json_response({"ok": True, "face": face, "plugin_version": self.__version__,
                                            "backend_base_url": self._get_backend_base_url(),
                                            "capabilities": self._stream_capabilities()}), 200

            if clean_path == "ping-www":
                return self._json_response({
                    "ok": True,
                    "connected": self._cached_internet_access(),
                }), 200

            if clean_path == "csrf-token":
                return self._handle_mutation_transport(request)

            if clean_path in self.MUTATION_ROUTES:
                if self._request_method(request) != "POST":
                    return self._config_json_response({"ok": False, "error": "method_not_allowed"}), 405
                if request.content_length is None or request.content_length > 24 * 1024:
                    return self._config_json_response({"ok": False, "error": "payload_too_large"}), 413

            if clean_path == "clock/challenge":
                return self._handle_clock_request(clean_path, request)

            if clean_path == "clock/sync":
                error = self._mutation_request_error(request)
                return error if error is not None else self._handle_clock_request(clean_path, request)

            auth_error = self._authorize_request(clean_path, request)
            if auth_error is not None:
                return auth_error

            if clean_path in self.MUTATION_ROUTES:
                error = self._mutation_request_error(request)
                if error is not None:
                    return error

            if clean_path == "update-status":
                return self._handle_update_status(request)

            if clean_path == "update":
                return self._handle_update(request)

            if clean_path == "pair":
                return self._handle_pair(request)

            if clean_path in ("register", "register-temp-code"):
                return self._handle_register_temp_code(request)

            if clean_path == "gps/phone":
                return self._handle_phone_gps(request)

            if clean_path == "gps":
                if self._request_method(request) != "GET":
                    return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
                response = self._json_response({"ok": True, "gps": self._get_gps_snapshot()})
                response.headers["Cache-Control"] = "no-store"
                return response, 200

            if clean_path in ("backend/check", "backend/test"):
                return self._handle_backend_diagnostic(clean_path == "backend/test", request)

            if clean_path == "backend/forget-token":
                self._forget_live_activity_state("API enrollment reset")
                self._write_backend_registration_state("")
                return self._json_response({"ok": True, "has_backend_token": False}), 200

            if clean_path == "status":
                logging.debug("[pwnagotchlink] status snapshot requested")
                network_interfaces = self._list_network_interfaces()
                hardware = self._hardware_information()
                whitelist_count = self._get_main_whitelist_count()
                logging.debug("[pwnagotchlink] status snapshot ready interfaces=%d whitelist=%s", len(network_interfaces), whitelist_count)
                return self._json_response({
                    "ok": True,
                    "name": self._get_name(),
                    "is_pairing_allowed": self._get_allow_pwnagotchlink_pairing(),
                    "has_backend_token": self._has_backend_auth_token(),
                    "local_mode": self._is_local_mode(),
                    "network_interfaces_count": len(network_interfaces),
                    "whitelist_count": whitelist_count,
                    "wlan_detected": any(i.get("is_wireless") for i in network_interfaces),
                    "pwnagotchi_version": self._get_pwnagotchi_version(),
                    "plugin_version": self.__version__,
                    "backend_base_url": self._get_backend_base_url(),
                    "enabled_plugins_count": self._get_enabled_plugins_count(),
                    "gps": self._get_gps_snapshot(),
                    "power_supply_type": self._get_power_supply_type(),
                    "board_model": hardware["board_model"],
                    "cpu_model": hardware["cpu_model"],
                    "cpu_cores": hardware["cpu_cores"],
                    "cpu_frequency_mhz": self._get_cpu_frequency_mhz(),
                    "ram_total_mb": hardware["ram_total_mb"],
                    "handshakes_dir": self._get_handshakes_dir(),
                }), 200

            if clean_path == "network-interfaces":
                return self._json_response({
                    "ok": True,
                    "network_interfaces": self._list_network_interfaces(force=True),
                }), 200

            if clean_path == "config/index":
                return self._handle_configuration_index(request)

            if clean_path == "config/section":
                name = self._request_arg(request, "plugin")
                if name is not None and not re.fullmatch(r"[A-Za-z0-9_-]+", str(name)):
                    return self._config_json_response({"ok": False, "error": "invalid_plugin_name"}), 400
                return self._handle_get_configuration(request, plugin_name=name, paged=True)

            if clean_path == "config":
                return self._handle_get_configuration(request)

            if clean_path == "config/save":
                return self._handle_save_configuration(request)

            if clean_path == "plugins":
                return self._handle_get_plugins(request)

            if clean_path in ("plugins/toggle", "plugin-toggle"):
                return self._handle_toggle_plugin(request)

            if clean_path in ("plugins/config/tree", "plugins/config/save"):
                name = str(self._request_arg(request, "plugin") or "").strip()
                if not re.fullmatch(r"[A-Za-z0-9_-]+", name):
                    return self._config_json_response({"ok": False, "error": "invalid_plugin_name"}), 400
                if clean_path.endswith("/tree"):
                    return self._handle_get_configuration(request, plugin_name=name)
                return self._handle_save_configuration(request, plugin_name=name)

            if clean_path == "plugins/config":
                return self._handle_get_plugin_config(request)

            if clean_path == "plugins/config/set":
                return self._handle_set_plugin_config(request)

            if clean_path == "plugins/config/add":
                return self._handle_add_plugin_config(request)

            if clean_path == "plugins/config/delete":
                return self._handle_delete_plugin_config(request)

            if clean_path == "handshakes/delete":
                return self._handle_delete_handshake(request)

            if clean_path == "handshakes/changes":
                return self._handle_handshake_changes(request)

            if clean_path == "handshakes":
                if self._request_arg(request, "limit") is not None:
                    return self._handle_handshake_snapshot_page(request)
                force = str(self._request_arg(request, "force") or "").lower() in ("1", "true", "yes")
                try:
                    handshakes, cursor, generation = self._handshake_snapshot(force=force)
                except Exception:
                    logging.exception("[pwnagotchlink] handshake snapshot unavailable")
                    return self._json_response({"ok": False, "error": "sync_store_unavailable"}), 503
                return self._json_response({
                    "ok": True,
                    "handshakes": handshakes,
                    "sync_cursor": cursor,
                    "sync_generation": generation,
                }), 200

            if clean_path in ("handshake/add-gps", "handshakes/add-gps"):
                return self._handle_add_handshake_gps(request)

            if clean_path == "handshake/set-location":
                return self._handle_add_handshake_gps(request, manual=True)

            if clean_path.startswith("handshake/"):
                return self._handle_get_handshake(clean_path)

            if clean_path == "handshakes/download":
                return self._handle_download_handshake(request)

            if clean_path == "live-activity/start":
                return self._handle_live_activity_start(request)

            if clean_path == "live-activity/stop":
                return self._handle_live_activity_stop(request)

            if clean_path == "stream":
                return self._stream_response()

            if clean_path == "logs":
                return self._logs_stream_response(request)

            if clean_path == "logs/download":
                return self._handle_download_log(request)

            if clean_path == "restart":
                return self._handle_restart(request)

            if clean_path == "reset-rpizero2-wifi":
                return self._handle_reset_rpizero2_wifi(request)

            if clean_path == "reboot":
                return self._handle_reboot(request)

            if clean_path == "shutdown":
                return self._handle_shutdown(request)

            if clean_path in ("disable-pairing-mode", "disable-pwnagotchi-pairing"):
                return self._handle_disable_pairing_mode(request)

            return self._json_response({
                "ok": False,
                "error": "not_found",
            }), 404

        except Exception:
            logging.exception("[pwnagotchlink] webhook error")
            return self._json_response({
                "ok": False,
                "error": "internal_webhook_error",
                "message": "The request could not be completed.",
            }), 500

    # -------------------------------------------------------------------------
    # IDENTITY + AUTH
    # -------------------------------------------------------------------------

    def _get_auth_max_skew_seconds(self):
        """Return the accepted timestamp drift for signed mobile requests."""
        try:
            options = self._get_plugin_options()
            raw = options.get("auth_max_skew_seconds", self.DEFAULT_AUTH_MAX_SKEW_SECONDS)
            value = self._safe_int(raw)
            if value is None:
                return self.DEFAULT_AUTH_MAX_SKEW_SECONDS
            return max(10, min(900, value))
        except Exception:
            logging.debug("[pwnagotchlink] failed reading auth_max_skew_seconds", exc_info=True)
            return self.DEFAULT_AUTH_MAX_SKEW_SECONDS

    def _build_auth_metadata(self):
        """Describe the request-signing contract expected by the companion app."""
        return {
            "required": True,
            "scheme": self.AUTH_SCHEME,
            "pairing_mode": "pair_then_signed_requests",
            "device_id": self._get_or_create_device_id(),
            "timestamp_header": self.AUTH_HEADER_TIMESTAMP,
            "nonce_header": self.AUTH_HEADER_NONCE,
            "signature_header": self.AUTH_HEADER_SIGNATURE,
            "max_skew_seconds": self._get_auth_max_skew_seconds(),
            "canonical_payload": "METHOD\\nPATH\\nSORTED_QUERY\\nBODY_SHA256\\nTIMESTAMP\\nNONCE",
            "canonical_query_format": "JSON array of [key, value] pairs sorted by key then value.",
            "path_notes": "Sign the real HTTP path, including the /plugins/pwnagotchlink prefix.",
            "pair_notes": "POST /pair is unsigned but requires CSRF and allow_pwnagotchlink_pairing=true. Public GET bootstrap routes do not authorize mutations.",
        }

    def _get_allow_pwnagotchlink_pairing(self):
        """Return whether a new or replacement pairing is currently allowed."""
        try:
            options = self._get_plugin_options()
            raw = options.get("allow_pwnagotchlink_pairing")
            if raw is None:
                raw = options.get("allow_pairing", False)

            if isinstance(raw, bool):
                return raw

            if isinstance(raw, str):
                return raw.strip().lower() in ("1", "true", "yes", "on")

            return bool(raw)

        except Exception:
            logging.debug("[pwnagotchlink] failed reading allow_pwnagotchlink_pairing", exc_info=True)
            return False

    def _log_pairing_mode_warning_if_needed(self):
        """Emit a loud boot warning when pairing mode is left enabled."""
        if not self._get_allow_pwnagotchlink_pairing():
            return

        logging.warning(
            "[pwnagotchlink] ⚠️⚠️⚠️ PAIRING MODE ENABLED AT BOOT: "
            "allow_pwnagotchlink_pairing=true leaves /pair open for a new or replacement mobile pairing. "
            "Disable it after use to avoid accidental re-pairing. ⚠️⚠️⚠️"
        )

    def _get_or_create_device_id(self):
        """Return the persisted device identifier, creating it on first use."""
        with self._lock:
            if self._device_id:
                return self._device_id

            identity = self._read_identity_file()
            device_id = identity.get("device_id")

            if device_id:
                self._device_id = str(device_id)
                return self._device_id

            device_id = str(uuid.uuid4())
            identity["device_id"] = device_id

            self._write_identity_file(identity)

            self._device_id = device_id
            return self._device_id

    def _get_registered_auth_token(self):
        """Return the long-lived token minted during the first successful pairing."""
        with self._lock:
            if self._auth_token:
                return self._auth_token

            identity = self._read_identity_file()
            auth_token = identity.get("auth_token")
            if auth_token:
                self._auth_token = str(auth_token)
                return self._auth_token

        return None

    def _has_registered_client(self):
        """Return whether one mobile client is already paired."""
        return bool(self._get_registered_auth_token())

    def _write_pairing_state(self, auth_token, client_id, client_name, app_version):
        """Persist the paired mobile client metadata and its long-lived auth token."""
        with self._lock:
            identity = self._read_identity_file()
            identity["auth_token"] = str(auth_token)
            identity["paired_client_id"] = str(client_id or "")
            identity["paired_client_name"] = str(client_name or "")
            identity["paired_app_version"] = str(app_version or "")
            identity["paired_at"] = self._now_ts()
            self._write_identity_file(identity)
            self._auth_token = str(auth_token)

    def _build_pairing_metadata(self):
        """Expose the pairing state in responses to simplify recovery/debugging."""
        identity = self._read_identity_file()
        return {
            "allow_pwnagotchlink_pairing": self._get_allow_pwnagotchlink_pairing(),
            "paired": self._has_registered_client(),
            "paired_client_id": identity.get("paired_client_id"),
            "paired_client_name": identity.get("paired_client_name"),
            "paired_app_version": identity.get("paired_app_version"),
            "paired_at": identity.get("paired_at"),
        }

    def _handle_pair(self, request):
        """Perform the one-shot app pairing flow and mint the long-lived auth token."""
        if self._request_method(request) != "POST":
            return self._json_response({
                "ok": False,
                "error": "method_not_allowed",
            }), 405

        payload = self._request_json(request)
        if not self._get_allow_pwnagotchlink_pairing():
            return self._json_response({
                "ok": False,
                "error": "pairing_not_allowed",
                "message": "Pairing is disabled. Set allow_pwnagotchlink_pairing=true to authorize /pair.",
                "pairing_error": {
                    "code": "allow_pwnagotchlink_pairing_disabled",
                    "retryable_after_config_change": True,
                    "required_config_key": "allow_pwnagotchlink_pairing",
                    "required_config_value": True,
                },
            }), 403

        app_version = self._coalesce(
            payload.get("app_version"),
            payload.get("version"),
        )
        client_id = self._coalesce(
            payload.get("client_id"),
            payload.get("install_id"),
            payload.get("device_id"),
        )
        client_name = self._coalesce(
            payload.get("client_name"),
            payload.get("device_name"),
            payload.get("phone_name"),
        )

        if not self._is_supported_pair_version(app_version):
            plugin_series = self._plugin_version_series()
            required_major = plugin_series[0] if plugin_series else self.REGISTER_MIN_APP_MAJOR
            return self._json_response({
                "ok": False,
                "error": "unsupported_app_version",
                "message": "This app version is not compatible with the plugin pairing flow.",
                "required_app_major": required_major,
                "required_app_series": ".".join(str(part) for part in plugin_series) if plugin_series else None,
            }), 400

        clock_sync = self._sync_clock_from_phone(payload.get("timestamp"))
        auth_token = secrets.token_hex(32)
        if not client_id:
            client_id = str(uuid.uuid4())

        replacing_existing_pairing = self._has_registered_client()
        self._write_pairing_state(
            auth_token=auth_token,
            client_id=client_id,
            client_name=client_name,
            app_version=app_version,
        )

        with self._gps_lock:
            self._phone_gps_history.clear()

        logging.info(
            "[pwnagotchlink] paired client '%s' (%s)%s",
            client_name or "unknown-client",
            client_id,
            " replacing previous pairing" if replacing_existing_pairing else "",
        )

        return self._json_response({
            "ok": True,
            "device_id": self._get_or_create_device_id(),
            "clock_sync": clock_sync,
            "name": self._get_name(),
            "version": self.__version__,
            "plugin_version": self.__version__,
            "pwnagotchi_version": self._get_pwnagotchi_version(),
            "pairing_allowed": self._get_allow_pwnagotchlink_pairing(),
            "has_backend_token": self._has_backend_auth_token(),
            "local_mode": self._is_local_mode(),
            "client_id": client_id,
            "auth_token": auth_token,
            "replaced_existing_pairing": replacing_existing_pairing,
            "auth": self._build_auth_metadata(),
            "pairing": self._build_pairing_metadata(),
        }), 200

    def _handle_register_temp_code(self, request):
        """Exchange a short-lived backend enrollment code for a long-lived backend token."""
        if self._request_method(request) != "POST":
            return self._json_response({
                "ok": False,
                "error": "method_not_allowed",
            }), 405

        code = str(self._request_json(request).get("code") or "").strip()
        if not code:
            return self._json_response({
                "ok": False,
                "error": "missing_code",
                "message": "The code JSON field is required.",
            }), 400

        if not self._has_registered_client():
            return self._json_response({
                "ok": False,
                "error": "not_paired",
                "message": "Local pairing is required before backend registration.",
            }), 401

        backend_base_url = self._get_backend_base_url()
        if not backend_base_url:
            return self._json_response({
                "ok": False,
                "error": "backend_unreachable",
                "message": "Backend base URL is not configured.",
            }), 502

        logging.info(
            "[pwnagotchlink] backend enrollment requested for device %s",
            self._get_or_create_device_id(),
        )

        try:
            proof = self._backend_enrollment_proof(code)
        except Exception:
            logging.exception("[pwnagotchlink] unable to prepare backend pairing proof")
            return self._json_response({"ok": False, "error": "pairing_proof_unavailable",
                                        "message": "Could not confirm the local pairing identity. Please try again."}), 500
        token_data, token_error = self._backend_post_json("/register-get-token", proof)
        if token_error is not None:
            return self._json_response(token_error), token_error.get("status", 502)

        backend_token = None
        if isinstance(token_data, dict):
            backend_token = (
                token_data.get("token")
                or token_data.get("backend_auth_token")
                or token_data.get("device_auth_token")
            )

        if not backend_token:
            return self._json_response({
                "ok": False,
                "error": "missing_backend_token",
                "message": "Backend response did not include a registration token.",
            }), 502

        if not self._write_backend_registration_state(backend_token):
            return self._json_response({
                "ok": False,
                "error": "token_store_failed",
                "message": "Failed to persist backend registration state.",
            }), 500

        hello_data, hello_error = self._backend_get_json(
            "/hello",
            token=backend_token,
        )
        if hello_error is not None:
            return self._json_response({
                "ok": False,
                "error": "backend_token_test_failed",
                "message": hello_error.get("message") or "Backend token validation failed.",
            }), 502

        if isinstance(hello_data, dict) and hello_data.get("ok") is False:
            return self._json_response({
                "ok": False,
                "error": "backend_token_test_failed",
                "message": hello_data.get("message") or "Backend hello rejected the token.",
            }), 502

        self._mark_backend_hello_success()
        logging.info(
            "[pwnagotchlink] backend enrollment completed for device %s",
            self._get_or_create_device_id(),
        )

        return self._json_response({
            "ok": True,
            "registered": True,
            "hello_ok": bool(hello_data.get("ok", True)) if isinstance(hello_data, dict) else True,
        }), 200

    def _is_supported_pair_version(self, app_version):
        """Accept only apps matching the plugin's major.minor version series."""
        series = self._parse_version_series(app_version)
        plugin_series = self._plugin_version_series()
        return series is not None and plugin_series is not None and series == plugin_series

    def _plugin_version_series(self):
        """Return the plugin's own (major, minor) compatibility series."""
        return self._parse_version_series(self.__version__)

    @staticmethod
    def _parse_version_series(version_value):
        """Extract the major.minor series from a semantic-ish version string."""
        version_text = str(version_value or "").strip()
        if not version_text:
            return None
        match = re.fullmatch(
            r"[vV]?(\d{1,9})\.(\d{1,9})(?:\.\d{1,9})?(?:[-+][0-9A-Za-z.+-]+)?(?:\s+.*)?",
            version_text,
        )
        if not match:
            return None
        return int(match.group(1)), int(match.group(2))

    def _sync_clock_from_phone(self, timestamp):
        """Use the paired phone as fallback only when the kernel is not NTP synchronized."""
        timestamp = self._safe_int(timestamp)
        if timestamp is None:
            return "not_requested"
        if not 1577836800 <= timestamp <= 4102444800:
            return "invalid_timestamp"
        try:
            # Serialize our clock writes, and recheck NTP immediately before changing time.
            with self._lock:
                result = subprocess.run(
                    ["timedatectl", "show", "--property=NTPSynchronized", "--value"],
                    capture_output=True, text=True, timeout=self.SYSTEM_COMMAND_TIMEOUT, check=True,
                )
                state = result.stdout.strip().lower()
                if state == "yes":
                    return "ntp_synchronized"
                if state != "no":
                    return "unavailable"
                if abs(time.time() - timestamp) <= 2:
                    return "already_aligned"
                time.clock_settime(time.CLOCK_REALTIME, timestamp)
                logging.info("[pwnagotchlink] clock synchronized from paired phone (NTP unsynchronized)")
                return "phone_synchronized"
        except Exception:
            logging.exception("[pwnagotchlink] phone clock synchronization unavailable")
            return "unavailable"

    def _handle_clock_request(self, path, request):
        """Authenticate time recovery with a short-lived, one-use monotonic challenge."""
        if self._request_method(request) != ("GET" if path == "clock/challenge" else "POST"):
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
        now = time.monotonic()
        if path == "clock/challenge":
            with self._lock:
                self._clock_challenges = {
                    key: expiry for key, expiry in self._clock_challenges.items() if expiry > now
                }
                # Evict the oldest live challenge instead of returning busy: an
                # unauthenticated client must not be able to block clock recovery.
                while self._clock_challenges and len(self._clock_challenges) >= self.CLOCK_CHALLENGE_LIMIT:
                    self._clock_challenges.pop(next(iter(self._clock_challenges)), None)
                challenge = secrets.token_hex(32)
                self._clock_challenges[challenge] = now + 30
            response = self._json_response({"ok": True, "challenge": challenge})
            response.headers["Cache-Control"] = "no-store"
            return response, 200
        nonce = self._request_header(request, self.AUTH_HEADER_NONCE)
        timestamp = self._safe_int(self._request_header(request, self.AUTH_HEADER_TIMESTAMP))
        signature = self._request_header(request, self.AUTH_HEADER_SIGNATURE)
        if not nonce or timestamp is None or not signature:
            return self._auth_error_response("auth_required", "Missing signed clock request.")
        # Consume atomically, even on bad signatures; never accept a replay after a clock jump.
        with self._lock:
            expiry = self._clock_challenges.pop(str(nonce), None)
        if expiry is None or expiry <= now:
            return self._auth_error_response("invalid_challenge", "Clock challenge expired or already used.")
        token = self._get_registered_auth_token()
        expected = self._compute_expected_signature(path, request, timestamp, nonce)
        if not token or not hmac.compare_digest(str(signature).strip().lower(), expected):
            return self._auth_error_response("invalid_signature", "Clock request signature verification failed.")
        result = self._sync_clock_from_phone(timestamp)
        response = self._json_response({"ok": result in (
            "phone_synchronized", "already_aligned", "ntp_synchronized"
        ), "clock_sync": result})
        response.headers["Cache-Control"] = "no-store"
        return response, 200

    def _authorize_request(self, clean_path, request):
        """Validate HMAC headers for every protected endpoint."""
        if clean_path == "pair":
            return None

        timestamp = self._request_header(request, self.AUTH_HEADER_TIMESTAMP)
        nonce = self._request_header(request, self.AUTH_HEADER_NONCE)
        signature = self._request_header(request, self.AUTH_HEADER_SIGNATURE)

        if not timestamp or not nonce or not signature or not self._get_registered_auth_token():
            return self._auth_error_response(
                error="auth_required",
                message="Missing signed-request headers.",
            )

        request_ts = self._safe_int(timestamp)
        if request_ts is None:
            return self._auth_error_response(
                error="invalid_timestamp",
                message="Timestamp header must be an integer unix timestamp.",
            )

        max_skew = self._get_auth_max_skew_seconds()
        now = self._now_ts()
        if abs(now - request_ts) > max_skew:
            return self._auth_error_response(
                error="stale_request",
                message="Request timestamp is outside the accepted drift window.",
            )

        nonce = str(nonce).strip()
        if not 8 <= len(nonce) <= 128:
            return self._auth_error_response(
                error="invalid_nonce",
                message="Nonce header has an invalid length.",
            )

        self._cleanup_recent_nonces(now, max_skew)

        with self._lock:
            if nonce in self._recent_nonces:
                return self._auth_error_response(
                    error="replayed_request",
                    message="This nonce was already used.",
                )

        expected_signature = self._compute_expected_signature(clean_path, request, request_ts, nonce)
        if not re.fullmatch(r"[a-fA-F0-9]{64}", str(signature)) or not hmac.compare_digest(
                str(signature).lower(), expected_signature):
            return self._auth_error_response(
                error="invalid_signature",
                message="Request signature verification failed.",
            )

        with self._lock:
            if nonce in self._recent_nonces:
                return self._auth_error_response(
                    error="replayed_request",
                    message="This nonce was already used.",
                )
            self._recent_nonces[nonce] = now

        return None

    def _auth_error_response(self, error, message):
        """Build a consistent authentication failure response for the mobile app."""
        payload = {
            "ok": False,
            "error": error,
            "message": message,
        }
        return self._json_response(payload), 401

    def _request_header(self, request, key):
        """Read one HTTP header defensively."""
        try:
            return request.headers.get(key)
        except Exception:
            return None

    def _canonical_request_path(self, request, clean_path):
        """Return the concrete HTTP path that must be signed by the mobile app."""
        try:
            request_path = str(getattr(request, "path", "") or "").strip()
            if request_path:
                return request_path
        except Exception:
            pass

        clean_path = str(clean_path or "").lstrip("/")
        return "/" + clean_path if clean_path else "/"

    def _canonical_query_string(self, request):
        """Sort query items deterministically so both sides sign the same string."""
        pairs = []

        try:
            for key in sorted(request.args.keys()):
                values = request.args.getlist(key)
                if not values:
                    pairs.append((key, ""))
                    continue
                for value in sorted("" if v is None else str(v) for v in values):
                    pairs.append((str(key), value))
        except Exception:
            logging.debug("[pwnagotchlink] failed to canonicalize query string", exc_info=True)

        return json.dumps(pairs, ensure_ascii=False, separators=(",", ":"))

    def _request_body_hash(self, request):
        """Hash the raw body so the signing format stays future-proof."""
        try:
            raw = request.get_data(cache=True) or b""
        except Exception:
            raw = b""

        return hashlib.sha256(raw).hexdigest()

    def _compute_expected_signature(self, clean_path, request, request_ts, nonce):
        """Compute the HMAC signature expected for the incoming HTTP request."""
        method = self._request_method(request)
        path = self._canonical_request_path(request, clean_path)
        query = self._canonical_query_string(request)
        body_hash = self._request_body_hash(request)
        payload = "\n".join((
            method,
            path,
            query,
            body_hash,
            str(request_ts),
            str(nonce),
        ))
        auth_token = self._get_registered_auth_token()
        if not auth_token:
            return ""
        secret = auth_token.encode("utf-8")
        return hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()

    def _cleanup_recent_nonces(self, now_ts, max_skew):
        """Forget nonces after the replay-protection window expires."""
        cutoff = int(now_ts) - max(30, int(max_skew) * 2)
        with self._lock:
            expired = [nonce for nonce, created_at in self._recent_nonces.items() if created_at < cutoff]
            for nonce in expired:
                self._recent_nonces.pop(nonce, None)


    def _backend_enrollment_proof(self, code):
        """Pin a stable Pi public key, signing the code and the current HMAC-paired iPhone."""
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec

        with self._lock:
            device_id = self._get_or_create_device_id()
            identity = self._read_identity_file()
            client_id = str(identity.get("paired_client_id") or "")
            if not client_id:
                raise ValueError("Local pairing metadata is missing")
            encoded_key = identity.get("backend_enrollment_private_key")
            if encoded_key:
                key = serialization.load_pem_private_key(encoded_key.encode("ascii"), password=None)
                if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
                    raise ValueError("Invalid enrollment identity key")
            else:
                key = ec.generate_private_key(ec.SECP256R1())
                encoded_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()).decode("ascii")
                identity["backend_enrollment_private_key"] = encoded_key
                self._write_identity_file(identity)
                if self._read_identity_file().get("backend_enrollment_private_key") != encoded_key:
                    raise ValueError("Enrollment identity key could not be persisted")
            message = "\n".join(("pwnagotchlink-enrollment-v1", device_id, client_id, str(code)))
            signature = key.sign(message.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
            return {"code": code, "device_id": device_id,
                    "device_public_key": key.public_key().public_bytes(serialization.Encoding.PEM,
                        serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii"),
                    "pairing_proof": base64.b64encode(signature).decode("ascii")}

    def _read_identity_file(self):
        """Load the plugin identity document from disk if it exists."""
        try:
            if not os.path.exists(self.IDENTITY_PATH):
                return {}

            with open(self.IDENTITY_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)

            if isinstance(data, dict):
                return data

        except Exception:
            logging.exception("[pwnagotchlink] failed reading identity file")

        return {}


    def _write_identity_file(self, identity):
        """Write the plugin identity document atomically with restrictive permissions."""
        try:
            directory = os.path.dirname(self.IDENTITY_PATH)
            os.makedirs(directory, exist_ok=True)

            tmp_path = self.IDENTITY_PATH + ".tmp"

            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(identity, f, ensure_ascii=False, indent=2, sort_keys=True)

            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.IDENTITY_PATH)
            os.chmod(self.IDENTITY_PATH, 0o600)

            logging.info(
                "[pwnagotchlink] identity file ready: %s",
                self.IDENTITY_PATH,
            )

        except Exception:
            logging.exception("[pwnagotchlink] failed writing identity file")

    def _is_local_mode(self):
        return self._get_plugin_options().get("local_mode", False) is True

    def _handle_backend_diagnostic(self, test_token, request):
        """Prove actual API reachability, or validate the stored bearer token, without exposing it."""
        if self._request_method(request) != "GET":
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
        if self._is_local_mode():
            return self._json_response({"ok": False, "local_mode": True, "error": "local_mode_enabled",
                                        "message": "Disable local mode to use the PwnagotchLink API."}), 403
        token = self._get_backend_auth_token() if test_token else None
        if test_token and not token:
            return self._json_response({"ok": False, "error": "missing_backend_token"}), 409
        data, error = self._backend_get_json("/hello" if test_token else "/healthz", token=token)
        if error is not None:
            # A network/5xx failure does not invalidate the persisted token.
            if test_token:
                self._clear_rejected_backend_token(token, error.get("status"), error)
            return self._json_response(error), error.get("status", 502)
        return self._json_response({"ok": isinstance(data, dict) and data.get("ok") is True,
                                    "local_mode": False, "has_backend_token": self._has_backend_auth_token()}), 200

    def _get_backend_base_url(self):
        # A local TOML override must never redirect a release to another backend.
        return self.BACKEND_BASE_URL

    @property
    def _backend_token_key(self):
        return "backend_auth_token" if self.RELEASE_CHANNEL == "production" else "backend_auth_token_preprod"

    def _clear_rejected_backend_token(self, token, status, data):
        """Forget the exact rejected token on invalid authentication or confirmed Premium expiry."""
        code = data.get("error") if isinstance(data, dict) else None
        if not token or (status, code) not in ((401, "invalid_token"), (403, "subscription_required")):
            return
        with self._lock:
            if self._get_backend_auth_token() == str(token):
                self._write_backend_registration_state("")
                self._forget_live_activity_state("API access rejected: %s" % code)

    def _has_backend_auth_token(self):
        """Return whether a backend enrollment token is already persisted."""
        identity = self._read_identity_file()
        return bool(identity.get(self._backend_token_key))

    def _get_backend_auth_token(self):
        """Return the backend bearer token persisted during backend enrollment."""
        identity = self._read_identity_file()
        token = identity.get(self._backend_token_key)
        return str(token) if token else None

    def _write_backend_registration_state(self, token):
        """Persist the backend enrollment token separately from the local app auth token."""
        try:
            with self._lock:
                identity = self._read_identity_file()
                identity[self._backend_token_key] = str(token)
                identity["backend_registered_at"] = self._now_ts()
                self._write_identity_file(identity)
                saved_identity = self._read_identity_file()
                return saved_identity.get(self._backend_token_key) == str(token)
        except Exception:
            logging.exception("[pwnagotchlink] failed writing backend registration state")
            return False

    def _mark_backend_hello_success(self):
        """Remember the last successful authenticated hello against the backend."""
        try:
            with self._lock:
                identity = self._read_identity_file()
                identity["backend_last_hello_at"] = self._now_ts()
                self._write_identity_file(identity)
        except Exception:
            logging.exception("[pwnagotchlink] failed writing backend hello timestamp")

    def _get_live_activity_mode(self):
        """Return the current Pwnagotchi mode using the backend wire format."""
        return "manu" if str(self._get_mode() or "").strip().upper() == "MANU" else "auto"

    def _is_wlan0_missing(self):
        """Return whether the expected wlan0 interface is absent."""
        try:
            return not any(
                str(item.get("name") or "") == "wlan0"
                for item in self._list_network_interfaces()
                if isinstance(item, dict)
            )
        except Exception:
            logging.debug("[pwnagotchlink] failed checking wlan0 presence", exc_info=True)
            return True

    def _live_activity_gps_state(self):
        """Only source availability leaves the device; never GPS coordinates."""
        with self._gps_lock:
            now = time.monotonic()
            phone_active = any(now - received + age <= self.PHONE_GPS_MAX_AGE
                               for _, received, age in self._phone_gps_history)
        receiver = self._get_gps_snapshot()
        return {"phone_gps_active": phone_active,
                "receiver_gps_active": receiver.get("detected")}

    def _build_live_activity_payload(self, session_id, started_at=None):
        """Build the backend Live Activity snapshot from current local state."""
        with self._lock:
            session_count = self._session_handshakes
        total_handshakes = self._get_handshakes_total()
        if total_handshakes is None or total_handshakes < session_count:
            total_handshakes = session_count

        payload = {
            "session_id": session_id,
            "plugin_session_id": str(self._session_id),
            "session_count": session_count,
            "total_handshakes": total_handshakes,
            "mode": self._get_live_activity_mode(),
            "missing_wlan": self._is_wlan0_missing(),
            "battery_level": self._get_battery_level(),
        }
        payload.update(self._live_activity_gps_state())
        if started_at is not None:
            payload["started_at"] = started_at
        return payload

    def _send_live_activity_heartbeat(self, session_id, token):
        """Send one Live Activity heartbeat snapshot to the backend."""
        payload = self._build_live_activity_payload(session_id)
        with self._lock:
            self.live_activity_session_count = payload["session_count"]

        data, error = self._backend_post_json(
            "/live-activity/heartbeat",
            payload,
            token=token,
        )
        if error is not None or (isinstance(data, dict) and data.get("ok") is False):
            details = error or data or {}
            logging.warning(
                "[pwnagotchlink] Live Activity heartbeat failed: %s",
                self._backend_error_code(details),
            )
            if details.get("error") == "activity_not_found":
                self._forget_live_activity_state("heartbeat activity_not_found")
            return False
        return True

    def _arm_live_activity_boot_resume(self):
        """Allow exactly one backend resume attempt for this plugin instance."""
        with self._lock:
            self._live_activity_boot_resume_stop_event.set()
            self._live_activity_boot_resume_stop_event = threading.Event()
            self._live_activity_boot_resume_armed = True
            self._live_activity_boot_resume_attempted = False

    def _trigger_live_activity_boot_resume(self, reason):
        """Start the one-shot Live Activity resume worker if it is still armed."""
        with self._lock:
            if not self._live_activity_boot_resume_armed:
                return
            if self._live_activity_boot_resume_attempted:
                return
            current_thread = self._live_activity_boot_resume_thread
            if current_thread is not None and current_thread.is_alive():
                return
            self._live_activity_boot_resume_armed = False
            self._live_activity_boot_resume_attempted = True

        worker = threading.Thread(
            target=self._resume_live_activity_after_boot,
            args=(reason,),
            daemon=True,
        )
        with self._lock:
            self._live_activity_boot_resume_thread = worker
        worker.start()

    def _resume_live_activity_after_boot(self, reason):
        """Resume an existing session or let the server opt in to auto-start after boot."""
        token = self._get_backend_auth_token()
        if not token:
            logging.info("[pwnagotchlink] Live Activity boot resume skipped: no backend token")
            return

        session_id = str(self._session_id)
        hello_path = "/hello?session_id=%s" % quote(session_id, safe="")
        logging.info("[pwnagotchlink] Live Activity boot resume hello triggered by %s", reason)
        stop_event = self._live_activity_boot_resume_stop_event
        for attempt in range(5):
            if stop_event.is_set() or self._is_local_mode() or self._get_backend_auth_token() != token:
                return
            payload = self._build_live_activity_payload(session_id, started_at=self._now_ts())
            data, error = self._backend_post_json("/live-activity/resume", payload, token=token)
            if stop_event.is_set() or self._is_local_mode() or self._get_backend_auth_token() != token:
                return
            # Rolling upgrades: older backends can still resume their existing session.
            if error is not None and error.get("status") == 404:
                data, error = self._backend_get_json(hello_path, token=token)
            if error is None:
                break
            retryable = error.get("status", 502) in (429, 500, 502, 503, 504) or error.get("error") == "push_token_unavailable"
            if not retryable or attempt == 4 or stop_event.wait(min(30, 2 ** (attempt + 1))):
                break
        if error is not None:
            logging.info(
                "[pwnagotchlink] Live Activity boot resume hello failed: %s",
                self._backend_error_code(error),
            )
            return

        if isinstance(data, dict) and data.get("ok") is False:
            logging.warning(
                "[pwnagotchlink] Live Activity boot resume hello rejected: %s",
                self._backend_error_code(data),
            )
            return

        if stop_event.is_set() or self._is_local_mode() or self._get_backend_auth_token() != token:
            return
        self._mark_backend_hello_success()
        if not (isinstance(data, dict) and data.get("live_activity") is True):
            logging.info("[pwnagotchlink] backend hello reports no active Live Activity")
            return

        resumed_session_id = str(data.get("live_activity_session_id") or "").strip()
        if not resumed_session_id:
            logging.warning("[pwnagotchlink] backend hello reported a Live Activity without a session id")
            return

        with self._lock:
            if stop_event.is_set() or self._is_local_mode() or self._get_backend_auth_token() != token:
                return
            self.live_activity_session_id = resumed_session_id
            self.live_activity_started_at = None
            self.live_activity_session_count = self._session_handshakes
            self.live_activity_enabled = True

        # A new API applies the resume snapshot and may push a post-restart event.
        # Do not immediately clear that event with an extra heartbeat. Older APIs
        # still need the initial heartbeat to receive the actual capture snapshot.
        resume_handled = data.get("resume_handled") is True
        if resume_handled or self._send_live_activity_heartbeat(resumed_session_id, token):
            logging.info("[pwnagotchlink] resumed Live Activity heartbeat for session %s", resumed_session_id)
            self._start_live_activity_heartbeats()

    def _handle_live_activity_start(self, request):
        """Start a backend-managed Live Activity for the current capture session."""
        if self._request_method(request) != "POST":
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
        if self._is_local_mode():
            return self._json_response({"ok": False, "error": "local_mode_enabled",
                                        "message": "Local mode is enabled. Disable it to continue."}), 403

        backend_token = self._get_backend_auth_token()
        if not backend_token:
            return self._json_response({
                "ok": False,
                "error": "backend_token_unavailable",
                "message": "Backend registration is required before starting a Live Activity.",
            }), 409

        with self._lock:
            if self.live_activity_enabled and self.live_activity_session_id:
                return self._json_response({
                    "ok": True,
                    "session_id": self.live_activity_session_id,
                    "started": False,
                    "already_active": True,
                }), 200
            session_id = str(self._session_id)
            started_at = self._now_ts()

        payload = self._build_live_activity_payload(session_id, started_at=started_at)
        data, error = self._backend_post_json(
            "/live-activity/start",
            payload,
            token=backend_token,
        )
        if error is not None:
            return self._json_response(error), int(error.get("status") or 502)
        if not isinstance(data, dict) or data.get("ok") is False:
            return self._json_response(data if isinstance(data, dict) else {
                "ok": False,
                "error": "invalid_backend_response",
            }), 502

        with self._lock:
            self.live_activity_session_id = session_id
            self.live_activity_started_at = started_at
            self.live_activity_session_count = payload["session_count"]
            self.live_activity_enabled = True
        self._start_live_activity_heartbeats()

        logging.info("[pwnagotchlink] Live Activity started via backend: session=%s apns_id=%s",
                     session_id, data.get("apns_id") or "none")
        response = dict(data)
        response.update({
            "session_id": session_id,
            "live_activity_enabled": True,
        })
        return self._json_response(response), 200

    def _handle_live_activity_stop(self, request):
        """Stop the current backend-managed Live Activity."""
        if self._request_method(request) != "POST":
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
        if not self._get_backend_auth_token():
            return self._json_response({
                "ok": False,
                "error": "backend_token_unavailable",
                "message": "Backend registration is required before stopping a Live Activity.",
            }), 409

        data, error = self._end_live_activity("app request", restart_on_failure=True)
        if error is not None:
            return self._json_response(error), int(error.get("status") or 502)
        return self._json_response(data), 200

    def _start_live_activity_heartbeats(self):
        """Start one heartbeat worker for the active Live Activity."""
        with self._lock:
            if not self.live_activity_enabled:
                return
            current_thread = self._live_activity_heartbeat_thread
            if current_thread is not None and current_thread.is_alive():
                return
            stop_event = threading.Event()
            self._live_activity_stop_event = stop_event

        def heartbeat_loop():
            interval = self.LIVE_ACTIVITY_HEARTBEAT_INTERVAL
            next_attempt = time.monotonic() + interval
            while not stop_event.wait(max(0, next_attempt - time.monotonic())):
                with self._lock:
                    if not self.live_activity_enabled or self._live_activity_stop_event is not stop_event:
                        return
                    session_id = self.live_activity_session_id
                try:
                    token = self._get_backend_auth_token()
                    if token:
                        self._send_live_activity_heartbeat(session_id, token)
                    else:
                        logging.warning("[pwnagotchlink] Live Activity heartbeat skipped: backend token unavailable")
                except Exception:
                    # One failed snapshot or unexpected transport exception must not
                    # permanently kill heartbeats for an otherwise active activity.
                    logging.exception("[pwnagotchlink] Live Activity heartbeat attempt failed; retrying on next interval")
                next_attempt += interval
                now = time.monotonic()
                if next_attempt <= now:
                    # No overlapping requests or catch-up burst after a long stall.
                    next_attempt = now + interval

        worker = threading.Thread(target=heartbeat_loop, daemon=True)
        with self._lock:
            self._live_activity_heartbeat_thread = worker
        worker.start()

    def _end_live_activity(self, reason, restart_on_failure=False):
        """Stop heartbeats and ask the backend to end the active Live Activity."""
        with self._lock:
            if not self.live_activity_enabled or not self.live_activity_session_id:
                return {
                    "ok": True,
                    "ended": False,
                    "already_ended": True,
                    "live_activity_enabled": False,
                }, None
            session_id = self.live_activity_session_id
            session_count = self._session_handshakes
            started_at = self.live_activity_started_at
            stop_event = self._live_activity_stop_event
            self.live_activity_enabled = False
            if stop_event is not None:
                stop_event.set()

        token = self._get_backend_auth_token()
        if not token:
            error = {
                "ok": False,
                "error": "backend_token_unavailable",
                "message": "Cannot end Live Activity without a backend token.",
                "status": 409,
            }
            data = None
        else:
            data, error = self._backend_post_json(
                "/live-activity/end",
                {
                    "session_id": session_id,
                    "session_count": session_count,
                    "total_handshakes": max(self._get_handshakes_total() or 0, session_count),
                    "mode": self._get_live_activity_mode(),
                    "missing_wlan": self._is_wlan0_missing(),
                },
                token=token,
            )
            if error is None and (not isinstance(data, dict) or data.get("ok") is False):
                error = {
                    "ok": False,
                    "error": (data or {}).get("error", "invalid_backend_response") if isinstance(data, dict) else "invalid_backend_response",
                    "message": (data or {}).get("message", "Backend did not confirm the Live Activity end.") if isinstance(data, dict) else "Backend returned an invalid response.",
                    "status": 502,
                }

        if error is not None:
            logging.warning("[pwnagotchlink] failed ending Live Activity (%s): %s", reason, self._backend_error_code(error))
            with self._lock:
                resume_heartbeats = restart_on_failure and token and self._get_backend_auth_token() == token
                if resume_heartbeats:
                    self.live_activity_session_id = session_id
                    self.live_activity_started_at = started_at
                    self.live_activity_session_count = session_count
                    self.live_activity_enabled = True
                    self._live_activity_heartbeat_thread = None
            if resume_heartbeats:
                self._start_live_activity_heartbeats()
            return None, error

        with self._lock:
            self.live_activity_session_id = None
            self.live_activity_started_at = None
            self.live_activity_session_count = 0
            self._live_activity_stop_event = None
            self._live_activity_heartbeat_thread = None
        response = dict(data) if isinstance(data, dict) else {"ok": True, "ended": True}
        response["live_activity_enabled"] = False
        logging.info("[pwnagotchlink] Live Activity ended via backend: session=%s reason=%s apns_id=%s",
                     session_id, reason, response.get("apns_id") or "none")
        return response, None

    def _forget_live_activity_state(self, reason):
        """Stop local heartbeats without asking the backend to end the activity."""
        with self._lock:
            stop_event = self._live_activity_stop_event
            self.live_activity_enabled = False
            self.live_activity_session_id = None
            self.live_activity_started_at = None
            self.live_activity_session_count = 0
            self._live_activity_stop_event = None
            self._live_activity_heartbeat_thread = None
        if stop_event is not None:
            stop_event.set()
        logging.info("[pwnagotchlink] forgot local Live Activity state (%s)", reason)

    def _queue_backend_handshake(self, handshake):
        """One sender and one pending count update; backend outages cannot accumulate threads."""
        with self._lock:
            if self._handshake_shutdown.is_set():
                return
            if self._backend_handshake_pending is not None:
                logging.info("[pwnagotchlink] coalescing pending backend notification: filename=%s session_count=%d",
                             handshake.get("filename"), self._session_handshakes)
            self._backend_handshake_pending = dict(handshake)
            if self._backend_handshake_running:
                return
            self._backend_handshake_running = True

        def send():
            while True:
                with self._lock:
                    pending = self._backend_handshake_pending
                    self._backend_handshake_pending = None
                    if self._handshake_shutdown.is_set() or pending is None:
                        self._backend_handshake_running = False
                        return
                try:
                    self._notify_backend_handshake(pending)
                except Exception:
                    logging.exception("[pwnagotchlink] backend handshake sender failed")
        try:
            threading.Thread(target=send, name="HandshakeNotify", daemon=True).start()
        except Exception:
            with self._lock:
                self._backend_handshake_running = False
            logging.exception("[pwnagotchlink] failed starting backend handshake sender")

    def _notify_backend_handshake(self, handshake):
        """Notify the enrolled backend that a new handshake was captured."""
        filename = ""
        handshake_id = ""
        access_point = ""
        if isinstance(handshake, dict):
            filename = str(handshake.get("filename") or handshake.get("name") or "")
            handshake_id = str(handshake.get("id") or "")
            access_point = str(
                handshake.get("access_point")
                or handshake.get("ssid")
                or handshake.get("network")
                or ""
            )

        log_label = filename or handshake_id or access_point or "unknown-handshake"
        backend_token = self._get_backend_auth_token()
        if not backend_token:
            logging.info(
                "[pwnagotchlink] skipping backend handshake notification for %s: no enrolled backend token",
                log_label,
            )
            return False

        with self._lock:
            session_count = self._session_handshakes
        payload = {
            "session_count": session_count,
            "mode": self._get_live_activity_mode(),
            "plugin_session_id": str(self._session_id),
            "has_gps": self._normalize_gps_payload(handshake.get("gps") if isinstance(handshake, dict) else None) is not None,
        }
        logging.info("[pwnagotchlink] requesting handshake notification via backend: filename=%s session_count=%d has_gps=%s",
                     log_label, session_count, payload["has_gps"])

        data = None
        error = None
        for attempt in range(1, self.BACKEND_HANDSHAKE_ATTEMPTS + 1):
            if self._handshake_shutdown.is_set() or self._get_backend_auth_token() != backend_token:
                return False
            data, error = self._backend_post_json(
                "/handshake",
                payload,
                token=backend_token,
            )
            if error is None:
                break

            logging.warning(
                "[pwnagotchlink] backend handshake notification failed for %s (id=%s attempt=%s/%s): %s",
                log_label,
                handshake_id or "unknown",
                attempt,
                self.BACKEND_HANDSHAKE_ATTEMPTS,
                self._backend_error_code(error),
            )
            if error.get("error") != "backend_unreachable" or attempt >= self.BACKEND_HANDSHAKE_ATTEMPTS:
                return False
            if self._handshake_shutdown.wait(self.BACKEND_HANDSHAKE_RETRY_DELAY):
                return False

        if isinstance(data, dict) and data.get("ok") is False:
            logging.warning(
                "[pwnagotchlink] backend rejected handshake notification for %s (id=%s): %s",
                log_label,
                handshake_id or "unknown",
                self._backend_error_code(data),
            )
            return False

        logging.info(
            "[pwnagotchlink] backend handshake result: filename=%s notification_sent=%s "
            "live_activity_updated=%s reason=%s apns_id=%s",
            log_label,
            data.get("notification_sent", "unknown") if isinstance(data, dict) else "unknown",
            data.get("live_activity_updated", "unknown") if isinstance(data, dict) else "unknown",
            data.get("reason") or "none" if isinstance(data, dict) else "invalid_response",
            data.get("apns_id") or "none" if isinstance(data, dict) else "none",
        )
        return True

    def _read_backend_json(self, response):
        raw = response.read(self.BACKEND_RESPONSE_MAX_BYTES + 1)
        if len(raw) > self.BACKEND_RESPONSE_MAX_BYTES:
            raise ValueError("backend response exceeds size limit")
        data = json.loads(raw.decode("utf-8")) if raw else {}
        if not isinstance(data, dict):
            raise ValueError("backend response must be a JSON object")
        return data

    @staticmethod
    def _backend_error_code(data):
        """Log stable diagnostic codes, never free-form server messages or bodies."""
        code = data.get("error") if isinstance(data, dict) else None
        return code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", code) else "unknown_error"

    def _backend_post_json(self, path, payload, token=None):
        """POST JSON to the backend and return either decoded data or a normalized error."""
        if self._is_local_mode():
            return None, {"ok": False, "status": 403, "error": "local_mode_enabled",
                          "message": "Disable local mode to use the PwnagotchLink API."}
        base_url = self._get_backend_base_url()
        if not base_url:
            return None, {
                "ok": False,
                "error": "backend_unreachable",
                "message": "Backend base URL is not configured.",
                "status": 502,
            }

        url = base_url + (path if str(path).startswith("/") else "/" + str(path))
        body = json.dumps(payload or {}, ensure_ascii=False).encode("utf-8")
        logging.debug("[pwnagotchlink] backend POST %s (timeout=%ss)", path, self.BACKEND_HTTP_TIMEOUT)
        headers = {
            "User-Agent": "PwnagotchLink/%s" % self.__version__,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if token:
            headers["Authorization"] = "Bearer %s" % str(token)
        req = Request(
            url,
            data=body,
            headers=headers,
            method="POST",
        )

        try:
            with urlopen(req, timeout=self.BACKEND_HTTP_TIMEOUT) as response:
                data = self._read_backend_json(response)
                logging.debug("[pwnagotchlink] backend POST %s -> HTTP %s", path,
                              getattr(response, "status", "unknown"))
                return data, None
        except HTTPError as e:
            try:
                data = self._read_backend_json(e)
            except Exception:
                # Broken/truncated HTTP error bodies must preserve the HTTP status.
                data = {}
            finally:
                e.close()
            logging.warning("[pwnagotchlink] backend POST %s -> HTTP %s error=%s",
                            path, e.code, self._backend_error_code(data))
            self._clear_rejected_backend_token(token, e.code, data)
            return None, {
                "ok": False,
                "error": data.get("error") or "register_get_token_failed",
                "message": data.get("message") or ("Backend returned HTTP %s." % e.code),
                "status": e.code,
            }
        except URLError as e:
            logging.warning(
                "[pwnagotchlink] backend POST %s unreachable: %s",
                url,
                type(getattr(e, "reason", e)).__name__,
            )
            return None, {
                "ok": False,
                "error": "backend_unreachable",
                "message": "Backend request failed or timed out.",
                "status": 502,
            }
        except Exception:
            logging.exception("[pwnagotchlink] backend POST request failed for %s", path)
            return None, {
                "ok": False,
                "error": "backend_unreachable",
                "message": "Backend request failed.",
                "status": 502,
            }

    def _backend_get_json(self, path, token=None):
        """GET JSON from the backend and optionally attach a bearer token."""
        if self._is_local_mode():
            return None, {"ok": False, "status": 403, "error": "local_mode_enabled",
                          "message": "Disable local mode to use the PwnagotchLink API."}
        base_url = self._get_backend_base_url()
        if not base_url:
            return None, {
                "ok": False,
                "error": "backend_unreachable",
                "message": "Backend base URL is not configured.",
                "status": 502,
            }

        url = base_url + (path if str(path).startswith("/") else "/" + str(path))
        headers = {
            "User-Agent": "PwnagotchLink/%s" % self.__version__,
            "Accept": "application/json",
        }
        if token:
            headers["Authorization"] = "Bearer %s" % str(token)
        logging.debug(
            "[pwnagotchlink] backend GET %s (timeout=%ss auth=%s)",
            url,
            self.BACKEND_HTTP_TIMEOUT,
            "bearer" if token else "none",
        )

        req = Request(url, headers=headers, method="GET")

        try:
            with urlopen(req, timeout=self.BACKEND_HTTP_TIMEOUT) as response:
                data = self._read_backend_json(response)
                logging.debug("[pwnagotchlink] backend GET %s -> HTTP %s", path,
                              getattr(response, "status", "unknown"))
                return data, None
        except HTTPError as e:
            try:
                data = self._read_backend_json(e)
            except Exception:
                # Broken/truncated HTTP error bodies must preserve the HTTP status.
                data = {}
            finally:
                e.close()
            logging.warning("[pwnagotchlink] backend GET %s -> HTTP %s error=%s",
                            path, e.code, self._backend_error_code(data))
            self._clear_rejected_backend_token(token, e.code, data)
            return None, {
                "ok": False,
                "error": data.get("error") or "backend_token_test_failed",
                "message": data.get("message") or ("Backend returned HTTP %s." % e.code),
                "status": int(e.code),
            }
        except URLError as e:
            logging.warning(
                "[pwnagotchlink] backend GET %s unreachable: %s",
                url,
                type(getattr(e, "reason", e)).__name__,
            )
            return None, {
                "ok": False,
                "error": "backend_unreachable",
                "message": "Backend request failed or timed out.",
                "status": 502,
            }
        except Exception:
            logging.exception("[pwnagotchlink] backend GET request failed for %s", path)
            return None, {
                "ok": False,
                "error": "backend_unreachable",
                "message": "Backend request failed.",
                "status": 502,
            }

    # -------------------------------------------------------------------------
    # RESTART
    # -------------------------------------------------------------------------

    def _download_update_file(self, url, limit):
        """Read bounded HTTPS release data without logging response bodies."""
        req = Request(url, headers={"User-Agent": "PwnagotchLink/" + self.__version__})
        with urlopen(req, timeout=self.UPDATE_TIMEOUT) as response:
            data = response.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError("Empty or oversized release asset")
        return data

    def _update_job_response(self, job):
        payload = dict(job)
        status = 502 if job["state"] == "failed" else (202 if job["state"] == "preparing" else 200)
        return self._json_response(payload), status

    def _handle_update_status(self, request):
        if self._request_method(request) != "GET":
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
        job_id = self._request_arg(request, "job_id")
        with self._update_job_lock:
            job = self._update_jobs.get(job_id)
            if job is not None:
                return self._update_job_response(job)
        return self._json_response({"ok": False, "error": "update_job_not_found"}), 404

    def _handle_update(self, request):
        """Legacy inline ACK or opt-in job; a job ID is never executed twice."""
        payload = self._request_json(request)
        if not isinstance(payload, dict) or set(payload) - {"tag", "prepare", "request_id", "channel"}:
            return self._json_response({"ok": False, "error": "invalid_update_request"}), 400
        channel = payload.get("channel", self.RELEASE_CHANNEL)
        if channel not in ("production", "preprod"):
            return self._json_response({"ok": False, "error": "invalid_update_request"}), 400
        tag = payload.get("tag")
        if tag is not None and not self._valid_update_tag(tag, channel):
            return self._json_response({"ok": False, "error": "invalid_release_tag"}), 400
        if "prepare" in payload or "request_id" in payload:
            job_id = payload.get("request_id")
            if payload.get("prepare") is not True or not isinstance(job_id, str) or not re.fullmatch(r"[0-9a-f]{32}", job_id):
                return self._json_response({"ok": False, "error": "invalid_update_request"}), 400
            with self._update_job_lock:
                existing = self._update_jobs.get(job_id)
                if existing is not None:
                    if existing.get("requested_tag") != tag or existing.get("channel") != channel:
                        return self._json_response({"ok": False, "error": "update_job_conflict"}), 409
                    return self._update_job_response(existing)
                if not self._update_lock.acquire(blocking=False):
                    return self._json_response({"ok": False, "error": "update_in_progress"}), 409
                if len(self._update_jobs) >= 8:
                    del self._update_jobs[next(iter(self._update_jobs))]
                job = {"ok": True, "job_id": job_id, "state": "preparing", "requested_tag": tag, "channel": channel}
                self._update_jobs[job_id] = job
            def install():
                try:
                    result = self._install_update(tag, channel)
                    with self._update_job_lock:
                        job.update(result, state="installed")
                    self._schedule_restart_in_mode(str(self._get_mode() or "AUTO").upper())
                except Exception:
                    logging.exception("[pwnagotchlink] asynchronous update failed")
                    with self._update_job_lock:
                        job.update(ok=False, state="failed", error="plugin_update_failed")
                    self._update_lock.release()
            try:
                threading.Thread(target=install, name="PwnagotchLinkUpdate", daemon=True).start()
            except Exception:
                with self._update_job_lock:
                    job.update(ok=False, state="failed", error="plugin_update_failed")
                self._update_lock.release()
                logging.exception("[pwnagotchlink] could not start update worker")
            with self._update_job_lock:
                return self._update_job_response(job)
        if not self._update_lock.acquire(blocking=False):
            return self._json_response({"ok": False, "error": "update_in_progress"}), 409
        try:
            result = self._install_update(tag, channel)
            self._schedule_restart_in_mode(str(self._get_mode() or "AUTO").upper())
            return self._json_response(result), 200
        except Exception:
            logging.exception("[pwnagotchlink] update failed tag=%s; restart not scheduled", tag)
            self._update_lock.release()
            return self._json_response({"ok": False, "error": "plugin_update_failed"}), 502

    @staticmethod
    def _valid_update_tag(tag, channel):
        base = r"[0-9]+\.[0-9]+\.[0-9]+"
        pattern = "v?" + base + r"-test\.[1-9][0-9]*" if channel == "preprod" else "v?" + base
        return isinstance(tag, str) and re.fullmatch(pattern, tag) is not None

    def _install_update(self, tag, channel):
        repository = "tiimjcb/pwnagotchlink-plugin"
        host = "api-preprod" if channel == "preprod" else "api"
        expected_url = "https://%s.pwnagotch.link" % host
        temporary = None
        try:
            logging.info("[pwnagotchlink] update requested repository=%s tag=%s",
                         repository, tag or "latest")
            if tag is None:
                if channel == "preprod":
                    # GitHub's /latest excludes pre-releases. Inspect the bounded catalog
                    # and order numbered builds numerically rather than by publish date.
                    candidates = []
                    for page in range(1, 11):
                        releases = json.loads(self._download_update_file(
                            "https://api.github.com/repos/%s/releases?per_page=100&page=%d" % (repository, page),
                            2 * 1024 * 1024))
                        if not isinstance(releases, list):
                            raise ValueError("Invalid release catalog")
                        for release in releases:
                            if not isinstance(release, dict):
                                raise ValueError("Invalid release entry")
                            candidate = release.get("tag_name")
                            assets = {asset.get("name") for asset in release.get("assets", [])
                                      if isinstance(asset, dict)}
                            if (release.get("draft") is False and release.get("prerelease") is True
                                    and self._valid_update_tag(candidate, channel)
                                    and {"pwnagotchlink.py", "pwnagotchlink.py.sha256"}.issubset(assets)):
                                candidates.append(candidate)
                        if len(releases) < 100:
                            break
                        if page == 10:
                            raise ValueError("Release catalog exceeds page limit")
                    if not candidates:
                        raise ValueError("No beta release available")
                    tag = max(candidates, key=lambda value: tuple(int(part) for part in
                              re.fullmatch(r"v?([0-9]+)\.([0-9]+)\.([0-9]+)-test\.([0-9]+)", value).groups()))
                else:
                    latest = json.loads(self._download_update_file(
                        "https://api.github.com/repos/%s/releases/latest" % repository, 256 * 1024))
                    if latest.get("draft") or latest.get("prerelease"):
                        raise ValueError("Latest stable release is not published")
                    tag = latest.get("tag_name", "")
                if not self._valid_update_tag(tag, channel):
                    raise ValueError("Latest release has an unsupported tag")
            base = "https://github.com/%s/releases/download/%s/" % (repository, tag)
            logging.info("[pwnagotchlink] update downloading release tag=%s", tag)
            source = self._download_update_file(base + "pwnagotchlink.py", self.UPDATE_MAX_BYTES)
            checksum = self._download_update_file(base + "pwnagotchlink.py.sha256", 1024).decode("ascii").strip()
            digest = hashlib.sha256(source).hexdigest()
            if not re.fullmatch(r"[0-9a-fA-F]{64} [ *]pwnagotchlink\.py", checksum) or not hmac.compare_digest(
                    digest, checksum[:64].lower()):
                raise ValueError("Release checksum mismatch")
            tree = ast.parse(source)
            compile(tree, "pwnagotchlink.py", "exec")
            plugin = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "PwnagotchLink")
            def constant(name):
                values = [ast.literal_eval(node.value) for node in plugin.body if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
                if len(values) != 1:
                    raise ValueError("Missing or duplicate release constant")
                return values[0]

            if (constant("__version__") != tag.lstrip("v") or constant("RELEASE_CHANNEL") != channel
                    or constant("BACKEND_BASE_URL") != expected_url or constant("UPDATE_REPOSITORY") != repository):
                raise ValueError("Release version or environment mismatch")
            logging.info("[pwnagotchlink] update verified tag=%s bytes=%d sha256=%s", tag, len(source), digest)
            target = os.path.realpath(__file__)
            previous = os.stat(target)
            with tempfile.NamedTemporaryFile(dir=os.path.dirname(target), prefix=".pwnagotchlink-update-",
                                             delete=False) as stream:
                temporary = stream.name
                stream.write(source)
                stream.flush()
                os.fchown(stream.fileno(), previous.st_uid, previous.st_gid)
                os.fchmod(stream.fileno(), previous.st_mode & 0o777)
                os.fsync(stream.fileno())
            shutil.copy2(target, target + ".bak")
            os.replace(temporary, target)
            temporary = None
            logging.info("[pwnagotchlink] update installed tag=%s path=%s; scheduling restart", tag, target)
            return {"ok": True, "tag": tag, "sha256": digest, "restarting": True}
        finally:
            if temporary is not None:
                os.unlink(temporary)

    def _handle_restart(self, request):
        """Validate the restart request and schedule the restart asynchronously."""
        try:
            payload = self._request_json(request)
            mode = str(payload.get("mode", "") if isinstance(payload, dict) else "").strip().upper()

            if mode not in ("AUTO", "MANU"):
                return self._json_response({
                    "ok": False,
                    "error": "invalid_mode",
                    "message": "mode must be 'auto' or 'manu'",
                }), 400

            self._forget_live_activity_state("restart")
            self._schedule_restart_in_mode(mode)

            return self._json_response({
                "ok": True,
                "restarting": True,
                "mode": mode.lower(),
            }), 200

        except Exception:
            logging.exception("[pwnagotchlink] restart handler error")
            return self._json_response({
                "ok": False,
                "error": "internal_error",
                "message": "The restart request could not be completed.",
            }), 500

    def _handle_reset_rpizero2_wifi(self, request):
        """Schedule the Raspberry Pi Zero 2 Wi-Fi reset command sequence."""
        try:
            self._forget_live_activity_state("Wi-Fi reset")
            commands = [
                "sudo modprobe -r brcmfmac",
                "sudo modprobe brcmfmac",
                "nohup sh -c 'sleep 5 && sudo reboot' >/dev/null 2>&1 &",
            ]

            logging.info("[pwnagotchlink] scheduling rpizero2 wifi reset commands")

            def run_commands():
                for command in commands:
                    try:
                        logging.info("[pwnagotchlink] running command: %s", command)
                        exit_code = os.system(command)
                        if exit_code != 0:
                            logging.warning(
                                "[pwnagotchlink] command failed with exit code %s: %s",
                                exit_code,
                                command,
                            )
                    except Exception:
                        logging.exception("[pwnagotchlink] command crashed: %s", command)

            threading.Thread(target=run_commands, daemon=True).start()

            return self._json_response({
                "ok": True,
                "scheduled": True,
                "commands_count": len(commands),
            }), 200

        except Exception:
            logging.exception("[pwnagotchlink] reset rpizero2 wifi handler error")
            return self._json_response({
                "ok": False,
                "error": "internal_error",
                "message": "The Wi-Fi reset request could not be completed.",
            }), 500

    def _handle_reboot(self, request):
        """Schedule a plain system reboot a few seconds after returning the response."""
        try:
            self._forget_live_activity_state("reboot")
            self._schedule_reboot()
            return self._json_response({
                "ok": True,
                "scheduled": True,
                "rebooting": True,
            }), 200
        except Exception:
            logging.exception("[pwnagotchlink] reboot handler error")
            return self._json_response({
                "ok": False,
                "error": "internal_error",
                "message": "The reboot request could not be completed.",
            }), 500

    def _handle_shutdown(self, request):
        """Schedule a plain system shutdown a few seconds after returning the response."""
        try:
            self._forget_live_activity_state("shutdown")
            self._schedule_shutdown()
            return self._json_response({
                "ok": True,
                "scheduled": True,
                "shutting_down": True,
            }), 200
        except Exception:
            logging.exception("[pwnagotchlink] shutdown handler error")
            return self._json_response({
                "ok": False,
                "error": "internal_error",
                "message": "The shutdown request could not be completed.",
            }), 500

    def _handle_disable_pairing_mode(self, request):
        """Disable future pairing attempts in the Pwnagotchi config file."""
        try:
            if self._request_method(request) != "POST":
                return self._json_response({
                    "ok": False,
                    "error": "method_not_allowed",
                }), 405

            mode = str(self._get_mode() or "").strip().upper()
            if mode not in ("AUTO", "MANU"):
                return self._json_response({
                    "ok": False,
                    "error": "invalid_mode",
                    "message": "mode must be 'auto' or 'manu'",
                }), 400

            changed, config_path, reason = self._disable_pairing_mode_in_config()

            if reason == "config_key_not_found":
                return self._json_response({
                    "ok": False,
                    "error": "cannot_disable_pairing_mode",
                    "message": "allow_pwnagotchlink_pairing was not found in the config file.",
                }), 400

            if reason == "config_file_not_found":
                return self._json_response({
                    "ok": False,
                    "error": "cannot_disable_pairing_mode",
                    "message": "Pwnagotchi config file not found.",
                }), 400

            self._forget_live_activity_state("pairing mode restart")
            self._schedule_restart_in_mode(mode)

            return self._json_response({
                "ok": True,
                "pairing_disabled": True,
                "restarting": True,
                "mode": mode.lower(),
                "config_path": config_path,
                "updated": changed,
            }), 200

        except Exception:
            logging.exception("[pwnagotchlink] disable pairing mode handler error")
            return self._json_response({
                "ok": False,
                "error": "internal_error",
                "message": "The pairing-mode request could not be completed.",
            }), 500

    def _schedule_restart_in_mode(self, mode):
        """Schedule a Pwnagotchi restart while preserving the requested mode."""
        logging.info("[pwnagotchlink] scheduling restart in %s mode", mode)

        def do_restart():
            time.sleep(self.RESTART_DELAY)
            try:
                import pwnagotchi as pwn
                pwn.restart(mode)
            except Exception:
                logging.exception("[pwnagotchlink] pwnagotchi.restart() failed, using fallback")
                if mode == "AUTO":
                    os.system("touch /root/.pwnagotchi-auto")
                    os.system("rm -f /root/.pwnagotchi-manual")
                else:
                    os.system("touch /root/.pwnagotchi-manual")
                    os.system("rm -f /root/.pwnagotchi-auto")
                os.system("service pwnagotchi restart")

        threading.Thread(target=do_restart, daemon=True).start()

    def _schedule_reboot(self):
        """Schedule a plain system reboot after a short delay."""
        logging.info("[pwnagotchlink] scheduling reboot")

        def do_reboot():
            time.sleep(5)
            try:
                exit_code = os.system("nohup sh -c 'sleep 1 && sudo reboot' >/dev/null 2>&1 &")
                if exit_code != 0:
                    logging.warning("[pwnagotchlink] reboot command failed with exit code %s", exit_code)
            except Exception:
                logging.exception("[pwnagotchlink] reboot command crashed")

        threading.Thread(target=do_reboot, daemon=True).start()

    def _schedule_shutdown(self):
        """Schedule a plain system shutdown after a short delay."""
        logging.info("[pwnagotchlink] scheduling shutdown")

        def do_shutdown():
            time.sleep(5)
            try:
                exit_code = os.system("nohup sh -c 'sleep 1 && sudo shutdown -h now' >/dev/null 2>&1 &")
                if exit_code != 0:
                    logging.warning("[pwnagotchlink] shutdown command failed with exit code %s", exit_code)
            except Exception:
                logging.exception("[pwnagotchlink] shutdown command crashed")

        threading.Thread(target=do_shutdown, daemon=True).start()

    # -------------------------------------------------------------------------
    # RESPONSE HELPERS
    # -------------------------------------------------------------------------

    def _now_ts(self):
        """Return the current Unix timestamp in seconds."""
        return int(time.time())

    def _with_ts(self, payload):
        """Clone a payload and attach the standard timestamp field."""
        data = dict(payload or {})
        data["ts"] = self._now_ts()
        return data

    def _with_sse_metadata(self, payload):
        """Clone an SSE payload and attach stream-level metadata."""
        data = self._with_ts(payload)
        data["session"] = self._session_id
        return data

    def _json_response(self, payload):
        """Serialize a JSON response while preserving the plugin timestamp convention."""
        return jsonify(self._with_ts(payload))

    def _request_method(self, request):
        """Read the request method defensively and normalize it to uppercase."""
        try:
            return str(getattr(request, "method", "GET") or "GET").upper()
        except Exception:
            return "GET"

    # -------------------------------------------------------------------------
    # STREAM PAYLOADS
    # -------------------------------------------------------------------------

    def _build_ui_state(self):
        """Assemble the live UI state exposed through status SSE updates."""
        face, message = self._read_ui_values("face", "status")
        mode = self._get_mode()
        channel = self._get_channel()
        aps_on_channel = self._get_aps_on_channel()
        handshakes_total = self._get_handshakes_total()
        latest_handshake = self._get_latest_handshake()
        battery = self._get_battery_level()

        with self._lock:
            session_handshakes = self._session_handshakes
            activity = self._activity

        is_waiting = activity in (
            self.ACTIVITY_WAITING,
            self.ACTIVITY_SLEEPING,
        )

        if activity == self.ACTIVITY_WAITING and face == self.AWAKE_FACE:
            is_waiting = False

        return self._with_ts({
            "face": face,
            "message": message,
            "mode": mode,
            "channel": channel,
            "aps_on_channel": aps_on_channel,
            "handshakes_session": session_handshakes,
            "handshakes_total": handshakes_total,
            "activity": activity,
            "is_waiting": is_waiting,
            "latest-handshake": latest_handshake,
            "battery": battery,
            "battery_plugged": self._battery_plugged(battery),
        })

    def _build_system_metrics_state(self):
        """Assemble periodically sampled system metrics for SSE clients."""
        return self._with_ts({
            "temperature": self._get_temperature(),
            "cpu": self._get_cpu_percent(),
            "ram": self._get_ram_percent(),
        })

    def _status_trigger_view(self, ui_state):
        """Extract visible UI fields used to detect meaningful status changes."""
        return {k: ui_state.get(k) for k in self._STATUS_TRIGGER_FIELDS}

    def _is_ignored_status_placeholder(self, ui_state):
        """Return whether the UI status is only a transient face/message placeholder."""
        face = ui_state.get("face")
        message = ui_state.get("message")
        key = (
            str(face).strip() if face is not None else None,
            str(message).strip() if message is not None else None,
        )
        return key in self._IGNORED_STATUS_PLACEHOLDERS

    def _publish_status_update_if_changed(self):
        """Broadcast a status update only when visible UI values have changed."""
        try:
            face, message = self._read_ui_values("face", "status")
            battery = self._get_battery_level()
            trigger_state = {
                "face": face, "message": message,
                "battery": battery, "battery_plugged": self._battery_plugged(battery),
            }

            with self._lock:
                if self._is_ignored_status_placeholder(trigger_state):
                    return
                if self._last_ui_state is not None:
                    last_comparable = self._status_trigger_view(self._last_ui_state)
                    if trigger_state == last_comparable:
                        return

            ui_state = self._build_ui_state()

            with self._lock:
                if self._is_ignored_status_placeholder(ui_state):
                    return

                comparable = self._status_trigger_view(ui_state)
                last_comparable = None
                if self._last_ui_state is not None:
                    last_comparable = self._status_trigger_view(self._last_ui_state)

                changed = comparable != last_comparable
                if changed:
                    self._last_ui_state = dict(ui_state)

            if changed:
                self._broadcast_event("status_update", ui_state)

        except Exception:
            logging.exception("[pwnagotchlink] failed to publish status update")

    def _remember_initial_status_state(self, ui_state):
        """Use the initial SSE snapshot as the comparison baseline."""
        with self._lock:
            if self._last_ui_state is None:
                self._last_ui_state = dict(ui_state)

    # -------------------------------------------------------------------------
    # SSE
    # -------------------------------------------------------------------------

    def _stream_capabilities(self):
        return ["handshake_journal_v1", "receiver_gps_sse_v1", "async_update_v1"]

    def _stream_info(self):
        """Advertise only a reconciled durable cursor; never scan captures on the SSE thread."""
        journal = None
        try:
            with closing(self._open_handshake_sync_store()) as connection, connection:
                connection.execute("BEGIN")
                reconciled = self._safe_int(self._sync_state_value(connection, "handshake_last_reconcile_at"))
                age = self._now_ts() - reconciled if reconciled is not None else None
                current = (age is not None and 0 <= age < self.HANDSHAKE_RECONCILE_INTERVAL
                           and not self._handshake_reconcile_lock.locked()
                           and self._sync_state_value(connection, "capture_metadata_version") == "2"
                           and self._sync_state_value(connection, "handshake_dir_fingerprint") ==
                               json.dumps(self._path_fingerprint(self._get_handshakes_dir()), sort_keys=True)
                           and self._potfile_cache_fingerprint ==
                               json.dumps(self._path_fingerprint(self._get_potfile_path()), sort_keys=True))
                journal = {"generation": self._sync_state_value(connection, "sync_generation"),
                           "cursor": int(connection.execute("SELECT COALESCE(MAX(revision), 0) FROM handshake_changes").fetchone()[0]),
                           "is_current": current}
        except Exception:
            logging.warning("[pwnagotchlink] journal negotiation unavailable", exc_info=True)
        return {"capabilities": self._stream_capabilities(), "handshake_journal": journal}

    def _publish_receiver_gps_if_changed(self):
        # All SSE subscribers share one sample and one publication every three seconds.
        with self._gps_lock:
            now = time.monotonic()
            if now - self._gps_stream_sample_at < 3:
                return
            self._gps_stream_sample_at = now
        snapshot = self._get_gps_snapshot()
        with self._gps_lock:
            if snapshot == self._gps_stream_snapshot:
                return
            self._gps_stream_snapshot = snapshot
        self._broadcast_event("receiver_gps_updated", snapshot)

    def _stream_response(self):
        """Create the SSE response consumed by the companion mobile application."""
        subscriber_id, subscriber_queue = self._add_subscriber()
        if subscriber_id is None:
            return self._json_response({
                "ok": False,
                "error": "too_many_streams",
                "message": "Too many live stream connections are already open.",
            }), 429

        released = False

        def release_subscriber():
            nonlocal released
            if released:
                return
            released = True
            self._remove_subscriber(subscriber_id)

        def generate():
            """Yield the initial state followed by subscriber events and keepalives."""
            try:
                yield self._format_sse("stream_info", self._stream_info())
                yield self._format_sse("receiver_gps_updated", self._get_gps_snapshot())
                initial_state = self._build_ui_state()
                self._remember_initial_status_state(initial_state)
                if not self._is_ignored_status_placeholder(initial_state):
                    yield self._format_sse("status_update", initial_state)
                yield self._format_sse(self.SYSTEM_METRICS_EVENT, self._build_system_metrics_state())

                next_gps_at = time.monotonic() + 3
                next_reconcile_at = time.monotonic() + self.HANDSHAKE_RECONCILE_INTERVAL
                next_metrics_at = time.monotonic() + self.SSE_SYSTEM_METRICS_INTERVAL
                next_keepalive_at = time.monotonic() + self.SSE_KEEPALIVE_INTERVAL

                while True:
                    now = time.monotonic()
                    if now >= next_gps_at:
                        self._publish_receiver_gps_if_changed()
                        next_gps_at = now + 3
                    if now >= next_reconcile_at:
                        self._schedule_handshake_reconciliation()
                        next_reconcile_at = now + self.HANDSHAKE_RECONCILE_INTERVAL
                    if now >= next_metrics_at:
                        yield self._format_sse(
                            self.SYSTEM_METRICS_EVENT,
                            self._build_system_metrics_state(),
                        )
                        next_metrics_at = now + self.SSE_SYSTEM_METRICS_INTERVAL
                        next_keepalive_at = now + self.SSE_KEEPALIVE_INTERVAL

                    timeout = max(0.0, min(next_metrics_at, next_keepalive_at, next_gps_at) - time.monotonic())

                    try:
                        item = subscriber_queue.get(timeout=timeout)
                    except queue.Empty:
                        if time.monotonic() >= next_keepalive_at:
                            yield ": keepalive\n\n"
                            next_keepalive_at = time.monotonic() + self.SSE_KEEPALIVE_INTERVAL
                        continue

                    if item is None:
                        break

                    yield self._format_sse(item.get("event", "message"), item.get("data", {}))

            except GeneratorExit:
                pass
            except Exception:
                logging.exception("[pwnagotchlink] SSE stream crashed")
            finally:
                release_subscriber()

        try:
            response = Response(
                stream_with_context(generate()),
                mimetype="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                },
            )
        except Exception:
            release_subscriber()
            raise
        response.call_on_close(release_subscriber)
        return response

    def _logs_stream_response(self, request):
        """Create a dedicated SSE log stream with an initial tail snapshot."""
        tail_lines = self._get_log_tail_lines(request)
        log_path = self._get_log_file_path()
        if not self._acquire_log_stream_slot():
            return self._json_response({
                "ok": False,
                "error": "too_many_log_streams",
                "message": "Too many live log streams are already open.",
            }), 429

        def generate():
            """Yield the initial snapshot then follow appended log lines."""
            state = None
            try:
                state = self._open_log_follow_state(log_path)
                snapshot = self._read_log_tail_snapshot(log_path, tail_lines, state)
                yield self._format_sse("snapshot", {
                    "path": log_path,
                    "requested_lines": tail_lines,
                    "lines": snapshot,
                }, include_session=False)

                next_keepalive_at = time.monotonic() + self.SSE_KEEPALIVE_INTERVAL
                next_emit_at = time.monotonic()
                pending_lines = deque(maxlen=self.LOG_STREAM_MAX_PENDING_LINES)
                dropped_lines = 0

                while not self._handshake_shutdown.is_set():
                    emitted = False
                    state = self._refresh_log_follow_state(log_path, state)

                    if state is None or state.get("handle") is None:
                        if time.monotonic() >= next_keepalive_at:
                            yield ": keepalive\n\n"
                            next_keepalive_at = time.monotonic() + self.SSE_KEEPALIVE_INTERVAL
                        self._handshake_shutdown.wait(self.LOG_STREAM_POLL_INTERVAL)
                        continue

                    for parsed in self._read_log_follow_lines(state):
                        if len(pending_lines) == pending_lines.maxlen:
                            dropped_lines += 1
                        pending_lines.append(parsed)

                    now = time.monotonic()
                    if pending_lines and now >= next_emit_at:
                        if dropped_lines:
                            yield self._format_sse("line", {"text":
                                "[pwnagotchlink] log stream skipped %d lines (client too slow)" % dropped_lines
                            }, include_session=False)
                            dropped_lines = 0
                        yield self._format_sse("line", pending_lines.popleft(), include_session=False)
                        emitted = True
                        now = time.monotonic()
                        next_emit_at = now + self.LOG_STREAM_EMIT_INTERVAL
                        next_keepalive_at = now + self.SSE_KEEPALIVE_INTERVAL

                    if not emitted and not pending_lines and time.monotonic() >= next_keepalive_at:
                        yield ": keepalive\n\n"
                        next_keepalive_at = time.monotonic() + self.SSE_KEEPALIVE_INTERVAL

                    self._handshake_shutdown.wait(self.LOG_STREAM_POLL_INTERVAL)

            except GeneratorExit:
                pass
            except Exception:
                logging.exception("[pwnagotchlink] log SSE stream crashed")
            finally:
                self._close_log_follow_state(locals().get("state"))

        spent = False

        def release_log_stream_slot():
            nonlocal spent
            if spent:
                return
            spent = True
            self._release_log_stream_slot()

        try:
            response = Response(
                stream_with_context(generate()),
                mimetype="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                },
            )
        except Exception:
            release_log_stream_slot()
            raise
        response.call_on_close(release_log_stream_slot)
        return response

    def _format_sse(self, event_name, payload, include_session=True):
        """Encode an SSE event frame with the plugin payload format."""
        if include_session:
            payload = self._with_sse_metadata(payload)
        else:
            payload = self._with_ts(payload)
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        return f"event: {event_name}\ndata: {data}\n\n"

    def _get_log_tail_lines(self, request):
        """Return the requested tail size for the log snapshot."""
        value = self._safe_int(self._request_arg(request, "lines"))
        if value is None:
            return self.LOGS_DEFAULT_TAIL_LINES
        return max(1, min(self.LOGS_MAX_TAIL_LINES, value))

    def _get_log_file_path(self):
        """Return the configured primary Pwnagotchi log file path."""
        try:
            if self._agent is not None:
                cfg = getattr(self._agent, "_config", {}) or {}
                path = cfg.get("main", {}).get("log", {}).get("path")
                if path:
                    return str(path)
        except Exception:
            logging.debug("[pwnagotchlink] failed reading log path from agent config", exc_info=True)

        return "/etc/pwnagotchi/log/pwnagotchi.log"

    def _read_log_tail_snapshot(self, log_path, tail_lines, state=None):
        """Read a bounded tail, leaving the same handle at the snapshot boundary."""
        own_state = state is None
        state = state or self._open_log_follow_state(log_path)
        if state is None:
            return []
        handle = state["handle"]
        try:
            end = handle.tell()
            start = max(0, end - self.LOG_SNAPSHOT_MAX_BYTES)
            handle.seek(start)
            raw = handle.read(end - start)
            # Never include the fragment of a line cut by the byte limit.
            if start:
                raw = raw.partition(b"\n")[2]
            parts = raw.split(b"\n")
            # Keep an unfinished last line for the follower instead of splitting it.
            state["partial"] = parts.pop()[:self.LOG_LINE_MAX_BYTES]
            state["partial_truncated"] = len(raw.rsplit(b"\n", 1)[-1]) > self.LOG_LINE_MAX_BYTES
            lines = (self._make_log_line_payload(line[:self.LOG_LINE_MAX_BYTES]) for line in parts)
            return list(deque((line for line in lines if line is not None), maxlen=tail_lines))
        except OSError:
            logging.exception("[pwnagotchlink] failed reading log tail snapshot")
            return []
        finally:
            if own_state:
                self._close_log_follow_state(state)

    def _open_log_follow_state(self, log_path, at_end=True):
        """Open once so snapshot and following share a file and an exact boundary."""
        try:
            handle = open(log_path, "rb")
        except FileNotFoundError:
            return None
        try:
            if at_end:
                handle.seek(0, os.SEEK_END)
            stat = os.fstat(handle.fileno())
            return {"handle": handle, "inode": stat.st_ino, "position": handle.tell(),
                    "partial": b"", "partial_truncated": False}
        except Exception:
            handle.close()
            raise

    def _read_log_follow_lines(self, state):
        """Bound work per poll and keep partial/oversized lines in bounded memory."""
        raw = state["handle"].read(self.LOG_READ_MAX_BYTES)
        parts = raw.split(b"\n")
        lines = []
        for index, part in enumerate(parts):
            available = self.LOG_LINE_MAX_BYTES - len(state["partial"])
            state["partial"] += part[:available]
            state["partial_truncated"] |= len(part) > available
            if index < len(parts) - 1:
                text = state["partial"] + (b" [truncated]" if state["partial_truncated"] else b"")
                parsed = self._make_log_line_payload(text)
                if parsed is not None:
                    lines.append(parsed)
                state["partial"] = b""
                state["partial_truncated"] = False
        return lines

    def _refresh_log_follow_state(self, log_path, state):
        """Reopen the follower when the log file is rotated or truncated."""
        if not state or state.get("handle") is None:
            return self._open_log_follow_state(log_path, at_end=False)

        handle = state["handle"]

        try:
            current_pos = handle.tell()
        except Exception:
            self._close_log_follow_state(state)
            return self._open_log_follow_state(log_path, at_end=False)

        if not os.path.exists(log_path):
            return state

        try:
            stat = os.stat(log_path)
        except Exception:
            logging.debug("[pwnagotchlink] failed stat on log file %s", log_path, exc_info=True)
            return state

        inode = getattr(stat, "st_ino", None)
        rotated = state.get("inode") is not None and inode != state.get("inode")
        truncated = stat.st_size < current_pos

        if not rotated and not truncated:
            state["position"] = current_pos
            return state

        logging.info(
            "[pwnagotchlink] reopening log follower for %s (rotated=%s truncated=%s)",
            log_path,
            rotated,
            truncated,
        )
        self._close_log_follow_state(state)

        return self._open_log_follow_state(log_path, at_end=False)

    def _close_log_follow_state(self, state):
        """Close a log follower file handle if one is open."""
        try:
            handle = (state or {}).get("handle")
            if handle is not None:
                handle.close()
        except Exception:
            pass

    def _make_log_line_payload(self, raw_line):
        """Normalize one raw log line for the SSE log stream."""
        if isinstance(raw_line, bytes):
            raw_line = raw_line.decode("utf-8", errors="replace")
        text = str(raw_line or "").rstrip("\r\n")
        if not text:
            return None

        return {"text": text}

    def _add_subscriber(self):
        """Register a bounded SSE subscriber queue and return its identifier."""
        with self._lock:
            if len(self._subscribers) >= self.SSE_MAX_SUBSCRIBERS:
                logging.warning("[pwnagotchlink] SSE subscriber limit reached (%d)", self.SSE_MAX_SUBSCRIBERS)
                return None, None
            subscriber_id = self._next_subscriber_id
            self._next_subscriber_id += 1
            subscriber_queue = queue.Queue(maxsize=self.SUBSCRIBER_QUEUE_SIZE)
            self._subscribers[subscriber_id] = subscriber_queue
        logging.info("[pwnagotchlink] SSE subscriber connected: %s", subscriber_id)
        return subscriber_id, subscriber_queue

    def _acquire_log_stream_slot(self):
        """Reserve one bounded log-stream slot for an active SSE response."""
        with self._lock:
            if self._log_stream_count >= self.SSE_MAX_LOG_STREAMS:
                logging.warning("[pwnagotchlink] log stream limit reached (%d)", self.SSE_MAX_LOG_STREAMS)
                return False
            self._log_stream_count += 1
            return True

    def _release_log_stream_slot(self):
        """Return a log-stream slot when its response closes."""
        with self._lock:
            self._log_stream_count = max(0, self._log_stream_count - 1)

    def _remove_subscriber(self, subscriber_id):
        """Remove an SSE subscriber queue when the client disconnects."""
        with self._lock:
            removed = self._subscribers.pop(subscriber_id, None)
        if removed is not None:
            self._safe_queue_put(removed, None)
            logging.info("[pwnagotchlink] SSE subscriber disconnected: %s", subscriber_id)

    def _broadcast_event(self, event_name, payload):
        """Push an event to all active subscribers and drop stalled ones."""
        with self._lock:
            subscribers = list(self._subscribers.items())

        dead_ids = []
        for subscriber_id, subscriber_queue in subscribers:
            try:
                subscriber_queue.put_nowait({
                    "event": event_name,
                    "data": dict(payload or {}),
                })
            except queue.Full:
                logging.warning("[pwnagotchlink] dropping slow subscriber: %s", subscriber_id)
                dead_ids.append(subscriber_id)
            except Exception:
                logging.exception("[pwnagotchlink] failed to push to subscriber: %s", subscriber_id)
                dead_ids.append(subscriber_id)

        for subscriber_id in dead_ids:
            self._remove_subscriber(subscriber_id)

    def _safe_queue_put(self, q, item):
        """Attempt a non-blocking queue write while suppressing queue errors."""
        try:
            if item is None:
                # Eviction must end the generator, even when its queue was full.
                # Otherwise it keeps emitting metrics but silently loses all live events.
                while True:
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        break
            q.put_nowait(item)
        except Exception:
            logging.debug("[pwnagotchlink] failed closing SSE subscriber", exc_info=True)

    # -------------------------------------------------------------------------
    # HANDSHAKES
    # -------------------------------------------------------------------------

    def _get_plugin_options(self):
        """Return plugin options from the plugin instance or the active agent config."""
        try:
            options = getattr(self, "options", None)
            if isinstance(options, dict) and options:
                return options
        except Exception:
            logging.debug("[pwnagotchlink] failed to read self.options", exc_info=True)

        try:
            if self._agent is not None:
                cfg = getattr(self._agent, "_config", {}) or {}
                options = cfg.get("main", {}).get("plugins", {}).get("pwnagotchlink", {}) or {}
                if isinstance(options, dict):
                    return options
        except Exception:
            logging.debug("[pwnagotchlink] failed to read plugin options from agent config", exc_info=True)

        return {}

    def _disable_pairing_mode_in_config(self):
        """Disable only this plugin's flag through the shared TOML transaction."""
        with self._lock:
            if not self._get_existing_config_path(for_write=True):
                return False, None, "config_file_not_found"
            try:
                path, raw, document = self._read_config_document()
            except FileNotFoundError:
                return False, None, "config_file_not_found"
            table = document.get("main", {}).get("plugins", {}).get("pwnagotchlink", {})
            key = next((key for key in ("allow_pwnagotchlink_pairing", "allow_pairing") if key in table), None)
            if key is None:
                return False, None, "config_key_not_found"
            value = table.unwrap().get(key) if hasattr(table, "unwrap") else table[key]
            if type(value) is not bool:
                raise ValueError("invalid_pairing_flag")
            if key == "allow_pwnagotchlink_pairing" and not value:
                return False, path, None
            changes = [{"operation": "set", "path": ["allow_pwnagotchlink_pairing"],
                        "type": "boolean", "value": "false"}]
            if key == "allow_pairing":
                changes.append({"operation": "delete", "path": [key]})
            self._commit_configuration_changes({"revision": self._config_revision(raw), "changes": changes,
                                                "scope": []}, plugin_name="pwnagotchlink")
            logging.info("[pwnagotchlink] pairing mode disabled in %s", path)
            return value, path, None

    def _get_existing_config_path(self, for_write=False):
        """The plugin-local example is never a mutation target."""
        paths = self.PWNAGOTCHI_CONFIG_PATHS
        for path in (paths[:1] if for_write else paths):
            try:
                if path and os.path.isfile(path):
                    return path
            except Exception:
                pass
        return None

    def _configuration_whitelist(self, document):
        main = document.get("main")
        if not isinstance(main, dict):
            raise ValueError("main_section_not_found")
        values = main.get("whitelist", [])
        values = values.unwrap() if hasattr(values, "unwrap") else values
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ValueError("invalid_whitelist")
        return values

    def _get_main_whitelist_count(self):
        """Return the number of SSIDs currently declared in main.whitelist."""
        try:
            with self._lock:
                _, _, document = self._read_config_document(cache=True)
                return len(self._configuration_whitelist(document))
        except Exception:
            logging.debug("[pwnagotchlink] failed to count main whitelist entries", exc_info=True)
            return 0

    def _get_handshakes_dir(self):
        """Resolve the directory that stores handshake capture files."""
        try:
            options = self._get_plugin_options()
            configured = options.get("handshakes_dir")
            if configured:
                configured = str(configured).strip()
                if configured:
                    return configured
        except Exception:
            logging.debug("[pwnagotchlink] failed to read configured handshakes_dir", exc_info=True)

        try:
            if self._agent is not None:
                cfg = getattr(self._agent, "_config", {}) or {}
                handshake_dir = cfg.get("bettercap", {}).get("handshakes")
                if handshake_dir:
                    return handshake_dir
        except Exception:
            logging.debug("[pwnagotchlink] failed to read handshakes dir from bettercap config", exc_info=True)

        for path in self.DEFAULT_HANDSHAKES_DIRS:
            try:
                if os.path.isdir(path):
                    return path
            except Exception:
                pass

        return self.DEFAULT_HANDSHAKES_DIRS[0]

    def _get_potfile_path(self):
        """Return the wpa-sec potfile path located next to handshake captures."""
        return os.path.join(self._get_handshakes_dir(), "wpa-sec.cracked.potfile")

    def _handle_download_log(self, request):
        """Copy the recent tail of the current log to a temp snapshot, send it, then delete it."""
        if self._request_method(request) != "GET":
            return self._json_response({
                "ok": False,
                "error": "method_not_allowed",
            }), 405

        log_path = self._get_log_file_path()
        if not os.path.isfile(log_path):
            logging.warning("[pwnagotchlink] log download requested but file is missing: %s", log_path)
            return self._json_response({
                "ok": False,
                "error": "log_not_found",
                "message": "The current Pwnagotchi log file is not available.",
            }), 404

        filename = "pwnagotchi-logs.log"
        temp_path = None

        try:
            fd, temp_path = tempfile.mkstemp(
                prefix="pwnagotchlink-log-",
                suffix=".log",
                dir=tempfile.gettempdir(),
            )
            os.close(fd)

            source_size = os.path.getsize(log_path)
            start_offset = max(0, source_size - self.LOG_DOWNLOAD_MAX_BYTES)
            logging.debug(
                "[pwnagotchlink] creating log download snapshot from %s (%d bytes total, offset=%d, max=%d) to %s",
                log_path,
                source_size,
                start_offset,
                self.LOG_DOWNLOAD_MAX_BYTES,
                temp_path,
            )

            with open(log_path, "rb") as src, open(temp_path, "wb") as dst:
                source_size = os.fstat(src.fileno()).st_size
                start_offset = max(0, source_size - self.LOG_DOWNLOAD_MAX_BYTES)
                src.seek(start_offset, os.SEEK_SET)
                if start_offset > 0:
                    skipped = src.readline(source_size - start_offset)
                    logging.debug(
                        "[pwnagotchlink] skipped leading partial log line chunk (%d bytes) for clean snapshot start",
                        len(skipped or b""),
                    )

                remaining = source_size - src.tell()
                while remaining > 0:
                    chunk = src.read(min(64 * 1024, remaining))
                    if not chunk:
                        break
                    dst.write(chunk)
                    remaining -= len(chunk)

            snapshot_size = os.path.getsize(temp_path)
            logging.debug(
                "[pwnagotchlink] log snapshot ready: %s (%d bytes)",
                temp_path,
                snapshot_size,
            )

            def cleanup_temp_copy():
                try:
                    if temp_path and os.path.exists(temp_path):
                        os.remove(temp_path)
                        logging.debug("[pwnagotchlink] deleted temporary log snapshot: %s", temp_path)
                except Exception:
                    logging.exception("[pwnagotchlink] failed deleting temporary log snapshot: %s", temp_path)

            try:
                response = send_file(
                    temp_path,
                    mimetype="text/plain",
                    as_attachment=True,
                    download_name=filename,
                )
            except TypeError:
                response = send_file(
                    temp_path,
                    mimetype="text/plain",
                    as_attachment=True,
                )

            # Flask's file passthrough otherwise bypasses Response.close callbacks.
            response.direct_passthrough = False
            response.call_on_close(cleanup_temp_copy)
            logging.debug(
                "[pwnagotchlink] sending log snapshot download: %s (%d bytes)",
                temp_path,
                snapshot_size,
            )
            return response

        except Exception:
            logging.exception("[pwnagotchlink] failed preparing log download from %s", log_path)
            if temp_path and os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                    logging.debug("[pwnagotchlink] cleaned up failed log snapshot: %s", temp_path)
                except Exception:
                    logging.exception("[pwnagotchlink] failed cleaning up broken log snapshot: %s", temp_path)
            return self._json_response({
                "ok": False,
                "error": "log_download_failed",
                "message": "Unable to prepare the log download.",
            }), 500

    def _handle_download_handshake(self, request):
        """Validate a download request and stream the selected capture file."""
        if self._request_method(request) != "GET":
            return self._json_response({
                "ok": False,
                "error": "method_not_allowed",
            }), 405

        pcap_path, filename, error_response = self._resolve_requested_handshake(request)
        if error_response is not None:
            return error_response

        logging.info("[pwnagotchlink] downloading handshake: %s", pcap_path)

        try:
            return send_file(
                pcap_path,
                mimetype=self._capture_mimetype(pcap_path),
                as_attachment=True,
                download_name=filename,
            )
        except TypeError:
            return send_file(
                pcap_path,
                mimetype=self._capture_mimetype(pcap_path),
                as_attachment=True,
            )

    def _handle_get_handshake(self, clean_path):
        """Return the details for a single handshake using the list item schema."""
        filename = unquote(clean_path[len("handshake/"):]).strip()
        if not filename:
            return self._json_response({
                "ok": False,
                "error": "missing_filename",
                "message": "filename path parameter is required",
            }), 400

        handshake, error_response = self._get_handshake_by_filename(filename)
        if error_response is not None:
            return error_response

        return self._json_response({
            "ok": True,
            "handshake": handshake,
        }), 200

    def _handle_delete_handshake(self, request):
        """Delete a handshake capture together with its related sidecar files."""
        pcap_path, filename, error_response = self._resolve_requested_handshake(request)
        if error_response is not None:
            return error_response

        with self._handshake_sync_lock, self._handshake_gps_lock:
            deleted = []
            missing = []
            failed = []

            for path in self._related_handshake_paths(pcap_path):
                if not os.path.exists(path):
                    missing.append(os.path.basename(path))
                    continue

                try:
                    os.remove(path)
                    deleted.append(os.path.basename(path))
                    logging.info("[pwnagotchlink] deleted handshake data: %s", path)
                except Exception:
                    failed.append({
                        "filename": os.path.basename(path),
                        "message": "Unable to delete file.",
                    })
                    logging.exception("[pwnagotchlink] failed deleting handshake data: %s", path)

            if failed:
                return self._json_response({
                    "ok": False,
                    "error": "delete_failed",
                    "filename": filename,
                    "deleted": deleted,
                    "missing": missing,
                    "failed": failed,
                }), 500

            self._record_handshake_delete(filename)
            with self._lock:
                stem = self._capture_stem(filename)
                for extension in self.CAPTURE_EXTENSIONS:
                    self._session_capture_names.pop(stem + extension, None)
        self._broadcast_event("handshake_deleted", {
            "filename": filename,
            "deleted": deleted,
        })

        return self._json_response({
            "ok": True,
            "filename": filename,
            "deleted": deleted,
            "missing": missing,
        }), 200

    def _handle_add_handshake_gps(self, request, manual=False):
        """Attach normalized GPS data to a handshake sidecar file."""
        if self._request_method(request) != "POST":
            return self._json_response({
                "ok": False,
                "error": "method_not_allowed",
            }), 405

        request_payload = self._request_json(request)
        filename = self._coalesce(
            request_payload.get("filename") if isinstance(request_payload, dict) else None,
            request_payload.get("file") if isinstance(request_payload, dict) else None,
        )

        pcap_path, filename, error_response = self._resolve_handshake_filename(filename)
        if error_response is not None:
            return error_response

        payload = self._extract_gps_payload(request_payload)
        if manual:
            coordinates = {key: payload.get(key) for key in ("latitude", "longitude")} if isinstance(payload, dict) else {}
            if all(isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
                   for value in coordinates.values()) and len(coordinates) == 2:
                gps = self._normalize_gps_payload(dict(coordinates, source="manual", received_at=time.time()))
            else:
                gps = None
        else:
            gps = self._validated_phone_gps(payload)
        if gps is None:
            return self._json_response({"ok": False, "error": "invalid_gps"}), 400
        try:
            with self._handshake_sync_lock:
                if not os.path.isfile(pcap_path):
                    return self._json_response({"ok": False, "error": "handshake_not_found"}), 404
                captured_at = self._handshake_capture_time(pcap_path)
                changed, selected = self._save_handshake_gps(pcap_path, gps, captured_at, replace_existing=manual)
                handshake, error_response = self._get_handshake_by_filename(filename, analyze_capture=False)
                if error_response is not None:
                    return error_response
                self._record_handshake_upsert(handshake)
        except OSError:
            logging.exception("[pwnagotchlink] failed writing handshake GPS")
            return self._json_response({"ok": False, "error": "write_failed"}), 500

        if changed:
            self._broadcast_event("handshake_gps_updated", {"filename": filename, "gps": selected})
        return self._json_response({
            "ok": True, "updated": changed, "filename": filename,
            "gps": selected, "handshake": handshake,
        }), 200

    def _gps_measurement_time(self, value):
        """Parse an explicit UTC/offset measurement time, never the receipt time."""
        try:
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return float(value) if math.isfinite(value) else None
            if isinstance(value, str):
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                if parsed.tzinfo is not None:
                    return parsed.timestamp()
        except (ValueError, OverflowError, OSError):
            pass
        return None

    def _validated_phone_gps(self, payload):
        if not isinstance(payload, dict):
            return None
        # The telemetry contract accepts JSON numbers, not numeric strings/bools.
        for key in ("latitude", "longitude", "accuracy"):
            value = payload.get(key)
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
                return None
        gps = self._normalize_gps_payload(payload)
        measured_at = self._gps_measurement_time(payload.get("timestamp"))
        if (gps is None or measured_at is None
                or not -self.PHONE_GPS_FUTURE_TOLERANCE <= time.time() - measured_at <= self.PHONE_GPS_MAX_AGE
                or not 0 <= gps["accuracy"] <= self.PHONE_GPS_MAX_ACCURACY):
            return None
        for key in ("altitude", "vertical_accuracy"):
            value = payload.get(key)
            if value is not None and (not isinstance(value, (int, float)) or isinstance(value, bool)
                                      or not math.isfinite(value) or (key == "vertical_accuracy" and value < 0)):
                return None
        gps.update(source="iphone", received_at=time.time())
        if payload.get("vertical_accuracy") is not None:
            gps["vertical_accuracy"] = payload["vertical_accuracy"]
        return gps

    def _handle_phone_gps(self, request):
        payload = self._request_json(request)
        if payload.get("enabled") is False:
            with self._gps_lock:
                self._phone_gps_history.clear()
            logging.info("[pwnagotchlink] phone GPS disabled; cached positions cleared")
            return self._config_json_response({"ok": True, "enabled": False}), 200
        gps = self._validated_phone_gps(payload)
        if gps is None:
            logging.warning("[pwnagotchlink] phone GPS rejected: invalid or expired measurement")
            return self._config_json_response({"ok": False, "error": "invalid_gps"}), 400
        measured_at = self._gps_measurement_time(gps["timestamp"])
        with self._gps_lock:
            # Retransmission must not reset monotonic aging of an old measurement.
            duplicate = any(all(previous.get(key) == gps.get(key) for key in
                                ("timestamp", "latitude", "longitude", "accuracy", "altitude", "vertical_accuracy"))
                            for previous, _, _ in self._phone_gps_history)
            if not duplicate:
                self._phone_gps_history.append((gps, time.monotonic(),
                                                max(0.0, time.time() - measured_at)))
        logging.info(
            "[pwnagotchlink] phone GPS received: accuracy_m=%.1f "
            "measured_at=%s age_s=%.1f duplicate=%s",
            gps["accuracy"], gps["timestamp"],
            gps["received_at"] - measured_at, duplicate,
        )
        return self._config_json_response({"ok": True, "enabled": True, "accepted": True,
                                           "duplicate": duplicate, "timestamp": gps["timestamp"]}), 200

    def _handshake_capture_time(self, capture_path):
        meta = self._read_json_file(self._meta_path_for_pcap(capture_path)) or {}
        return self._safe_float(meta.get("captured_at")) or os.stat(capture_path).st_mtime

    def _gps_rank(self, gps, captured_at):
        if gps is None:
            return None
        if gps.get("source") == "manual":
            return (-1, 0, 0)
        measured_at = self._gps_measurement_time(gps.get("timestamp"))
        distance = abs(measured_at - captured_at) if measured_at is not None else None
        if distance is not None and distance > self.PHONE_GPS_MAX_AGE:
            return None
        # Unknown provenance/time can belong to an external GPS provider's sidecar.
        # Preserve it conservatively instead of inventing quality information.
        receiver = gps.get("source") != "iphone"
        return (0 if receiver else 1, distance if distance is not None else 0,
                gps.get("accuracy") if gps.get("accuracy") is not None else float("inf"))

    def _read_handshake_gps(self, capture_path, captured_at):
        native = self._normalize_gps_payload(self._read_json_file(self._gps_path_for_pcap(capture_path)))
        own = self._normalize_gps_payload(self._read_json_file(self._link_gps_path(capture_path)))
        candidates = [gps for gps in (native, own) if self._gps_rank(gps, captured_at) is not None]
        return min(candidates, key=lambda gps: self._gps_rank(gps, captured_at)) if candidates else None

    def _link_gps_path(self, capture_path):
        return self._capture_stem(capture_path) + self.LINK_GPS_SUFFIX

    def _save_handshake_gps(self, capture_path, gps, captured_at, replace_existing=False):
        """Serialize our writers; never overwrite the native GPS plugin's sidecar."""
        gps = self._normalize_gps_payload(gps)
        with self._handshake_gps_lock:
            existing = self._read_handshake_gps(capture_path, captured_at)
            rank = self._gps_rank(gps, captured_at)
            if not replace_existing and (rank is None or (existing is not None and
                    (existing.get("timestamp") is None
                     or self._gps_rank(existing, captured_at) <= rank))):
                return False, existing
            temporary = None
            try:
                descriptor, temporary = tempfile.mkstemp(prefix=".pwnagotchlink-gps-", dir=os.path.dirname(capture_path))
                with os.fdopen(descriptor, "w", encoding="utf-8") as target:
                    json.dump(self._gps_payload_for_sidecar(gps), target, allow_nan=False)
                os.replace(temporary, self._link_gps_path(capture_path))
            finally:
                if temporary is not None and os.path.exists(temporary):
                    os.unlink(temporary)
            measured_at = self._gps_measurement_time(gps["timestamp"])
            logging.info(
                "[pwnagotchlink] handshake GPS added: filename=%s source=%s "
                "accuracy_m=%s measured_at=%s capture_offset_s=%s",
                os.path.basename(capture_path), gps.get("source"),
                gps.get("accuracy"), gps["timestamp"], round(measured_at - captured_at, 1) if measured_at is not None else None,
            )
            return True, gps

    def _attach_cached_handshake_gps(self, filename):
        if not filename:
            return
        capture_path = filename if os.path.isabs(filename) else os.path.join(self._get_handshakes_dir(), filename)
        captured_at = self._handshake_capture_time(capture_path)
        receiver = self._get_gps_snapshot()
        gps = None
        if receiver.get("state") == "fix":
            gps = {key: receiver.get(key) for key in ("latitude", "longitude", "altitude")}
            gps.update(source="bettercap", timestamp=receiver["updated_at"])
        else:
            with self._gps_lock:
                candidates = [dict(item) for item, received, age in self._phone_gps_history
                              if time.monotonic() - received + age <= self.PHONE_GPS_MAX_AGE
                              and self._gps_rank(item, captured_at) is not None]
            if candidates:
                gps = min(candidates, key=lambda item: self._gps_rank(item, captured_at))
        if gps is not None:
            self._save_handshake_gps(capture_path, gps, captured_at)

    def _resolve_requested_handshake(self, request):
        """Read mutation targets from JSON, and download targets from the query."""
        payload = self._request_json(request) if self._request_method(request) == "POST" else request.args
        filename = payload.get("filename") or payload.get("file")
        return self._resolve_handshake_filename(filename)

    def _resolve_handshake_filename(self, filename):
        """Validate a handshake filename and resolve it inside the handshake directory."""
        filename = str(filename or "").strip()
        if not filename:
            return None, None, (self._json_response({
                "ok": False,
                "error": "missing_filename",
                "message": "filename is required",
            }), 400)

        if "/" in filename or "\\" in filename or "\x00" in filename:
            return None, None, (self._json_response({
                "ok": False,
                "error": "invalid_filename",
                "message": "filename must not contain a path",
            }), 400)

        filename = os.path.basename(filename)
        if not filename.endswith(self.CAPTURE_EXTENSIONS) or os.path.splitext(filename)[0] in ("", ".", ".."):
            return None, None, (self._json_response({
                "ok": False,
                "error": "invalid_filename",
                "message": "filename must be a .pcap or .pcapng file",
            }), 400)

        pcap_path = os.path.abspath(os.path.join(self._get_handshakes_dir(), filename))
        handshakes_dir = os.path.abspath(self._get_handshakes_dir())

        if not self._is_path_inside_dir(pcap_path, handshakes_dir):
            return None, None, (self._json_response({
                "ok": False,
                "error": "invalid_filename",
            }), 400)

        if not os.path.isfile(pcap_path):
            return None, None, (self._json_response({
                "ok": False,
                "error": "handshake_not_found",
                "filename": filename,
            }), 404)

        return pcap_path, filename, None

    def _request_json(self, request):
        """Return a JSON body only when the request payload is a dictionary."""
        try:
            payload = request.get_json(silent=True)
            if isinstance(payload, dict):
                return payload
        except Exception:
            pass
        return {}

    def _extract_gps_payload(self, request_payload):
        """Collect GPS input from nested or flat JSON bodies."""
        if isinstance(request_payload, dict):
            gps = self._coalesce(
                request_payload.get("gps"),
                request_payload.get("payload"),
            )
            if isinstance(gps, dict):
                return gps
            if isinstance(gps, str):
                try:
                    parsed = json.loads(gps)
                    if isinstance(parsed, dict):
                        return parsed
                except Exception:
                    pass
            if any(key in request_payload for key in (
                    "latitude", "longitude", "lat", "lon", "lng", "Latitude", "Longitude")):
                return request_payload

        return {}

    def _request_arg(self, request, key):
        """Return a query-string argument while tolerating request access errors."""
        try:
            return request.args.get(key)
        except Exception:
            return None

    def _related_handshake_paths(self, pcap_path):
        """Yield every file path that should be treated as part of one handshake bundle."""
        base_without_ext = self._capture_stem(pcap_path)
        seen = set()
        paths = [
            pcap_path,
            *(base_without_ext + extension for extension in self.CAPTURE_EXTENSIONS),
            self._meta_path_for_pcap(pcap_path),
            self._gps_path_for_pcap(pcap_path),
            self._link_gps_path(pcap_path),
            base_without_ext + ".pwnagotchlink.data",
            pcap_path + ".pwnagotchlink.data",
        ]

        for path in paths:
            if path in seen:
                continue
            seen.add(path)
            yield path

    def _is_path_inside_dir(self, path, directory):
        """Return whether a path resolves inside the provided directory."""
        try:
            return os.path.commonpath([os.path.realpath(path), os.path.realpath(directory)]) == os.path.realpath(directory)
        except Exception:
            return False

    def _initialize_handshake_sync_store(self):
        """Create the rebuildable SQLite store used for incremental handshake sync."""
        with self._sync_store_init_lock:
            self._initialize_handshake_sync_store_locked()

    def _initialize_handshake_sync_store_locked(self):
        if self._sync_store_initialized_path == self.SYNC_DB_PATH and os.path.isfile(self.SYNC_DB_PATH):
            return
        try:
            directory = os.path.dirname(self.SYNC_DB_PATH)
            os.makedirs(directory, exist_ok=True)
            with closing(sqlite3.connect(self.SYNC_DB_PATH, timeout=2)) as connection, connection:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA synchronous=NORMAL")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS handshake_index ("
                    "filename TEXT PRIMARY KEY, payload_json TEXT NOT NULL, "
                    "pcap_mtime_ns INTEGER, pcap_size INTEGER, revision INTEGER NOT NULL)"
                )
                columns = {row[1] for row in connection.execute("PRAGMA table_info(handshake_index)")}
                for column in ("sidecar_fingerprint", "capture_fingerprint"):
                    if column not in columns:
                        connection.execute("ALTER TABLE handshake_index ADD COLUMN " + column + " TEXT")
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS handshake_changes ("
                    "revision INTEGER PRIMARY KEY AUTOINCREMENT, operation TEXT NOT NULL, "
                    "filename TEXT NOT NULL, payload_json TEXT, created_at INTEGER NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS sync_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                connection.execute("INSERT OR IGNORE INTO sync_state(key, value) VALUES('sync_generation', ?)",
                                   (uuid.uuid4().hex,))
            os.chmod(self.SYNC_DB_PATH, 0o600)
            self._sync_store_initialized_path = self.SYNC_DB_PATH
        except Exception:
            logging.exception("[pwnagotchlink] failed initializing handshake sync store")
            raise

    def _open_handshake_sync_store(self):
        """Open one short-lived connection suitable for the plugin's worker threads."""
        self._initialize_handshake_sync_store()
        connection = sqlite3.connect(self.SYNC_DB_PATH, timeout=2)
        try:
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.row_factory = sqlite3.Row
            return connection
        except Exception:
            connection.close()
            raise

    def _sync_state_value(self, connection, key):
        row = connection.execute("SELECT value FROM sync_state WHERE key = ?", (key,)).fetchone()
        return row["value"] if row is not None else None

    def _set_sync_state_value(self, connection, key, value):
        connection.execute(
            "INSERT INTO sync_state(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )

    def _path_fingerprint(self, path):
        try:
            stat_result = os.stat(path)
            return {
                "device": getattr(stat_result, "st_dev", None),
                "inode": getattr(stat_result, "st_ino", None),
                "mtime_ns": getattr(stat_result, "st_mtime_ns", int(stat_result.st_mtime * 1000000000)),
                "size": stat_result.st_size,
            }
        except OSError:
            return None

    def _handshake_sidecar_fingerprint(self, capture_path):
        return json.dumps([self._path_fingerprint(path) for path in (
            self._meta_path_for_pcap(capture_path), self._gps_path_for_pcap(capture_path),
            self._link_gps_path(capture_path))], sort_keys=True)

    def _record_handshake_upsert(self, handshake, connection=None, capture_fingerprint=None, sidecar_fingerprint=None):
        with self._handshake_sync_lock:
            return self._record_handshake_upsert_locked(handshake, connection, capture_fingerprint, sidecar_fingerprint)

    def _record_handshake_upsert_locked(self, handshake, connection=None, capture_fingerprint=None, sidecar_fingerprint=None):
        """Persist one changed handshake and append an idempotent upsert revision."""
        if not isinstance(handshake, dict) or not handshake.get("filename"):
            return None
        owns_connection = connection is None
        try:
            if owns_connection:
                connection = self._open_handshake_sync_store()
            filename = str(handshake["filename"])
            pcap_path = os.path.join(self._get_handshakes_dir(), filename)
            actual_fingerprint = self._path_fingerprint(pcap_path) or {}
            fingerprint = capture_fingerprint
            if fingerprint is None:
                with self._capture_metadata_lock:
                    cached = self._capture_metadata_cache.get(pcap_path)
                # Cheap GPS/capture commits use cached analysis only. A miss must stay dirty
                # so the next background scan fills optional metadata without blocking this POST.
                fingerprint = actual_fingerprint if cached and cached[0] == actual_fingerprint else {}
            fingerprint_json = json.dumps(fingerprint, sort_keys=True)
            sidecars = sidecar_fingerprint if sidecar_fingerprint is not None else self._handshake_sidecar_fingerprint(pcap_path)
            existing = connection.execute("SELECT * FROM handshake_index WHERE filename = ?", (filename,)).fetchone()
            if (existing is not None and "capture" not in handshake
                    and existing["capture_fingerprint"] == json.dumps(actual_fingerprint, sort_keys=True)):
                previous_capture = json.loads(existing["payload_json"]).get("capture")
                if previous_capture:
                    handshake["capture"] = previous_capture
                    fingerprint = actual_fingerprint
                    fingerprint_json = json.dumps(fingerprint, sort_keys=True)
            payload_json = json.dumps(handshake, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            if existing is not None and existing["payload_json"] == payload_json:
                connection.execute("UPDATE handshake_index SET sidecar_fingerprint = ?, capture_fingerprint = ?, "
                                   "pcap_mtime_ns = ?, pcap_size = ? WHERE filename = ?",
                                   (sidecars, fingerprint_json, fingerprint.get("mtime_ns"), fingerprint.get("size"), filename))
                if owns_connection:
                    connection.commit()
                return None
            cursor = connection.execute(
                "INSERT INTO handshake_changes(operation, filename, payload_json, created_at) "
                "VALUES('upsert', ?, ?, ?)",
                (filename, payload_json, self._now_ts()),
            )
            revision = int(cursor.lastrowid)
            connection.execute(
                "INSERT INTO handshake_index(filename, payload_json, pcap_mtime_ns, pcap_size, revision, sidecar_fingerprint, capture_fingerprint) "
                "VALUES(?, ?, ?, ?, ?, ?, ?) ON CONFLICT(filename) DO UPDATE SET "
                "payload_json = excluded.payload_json, pcap_mtime_ns = excluded.pcap_mtime_ns, "
                "pcap_size = excluded.pcap_size, revision = excluded.revision, sidecar_fingerprint = excluded.sidecar_fingerprint, "
                "capture_fingerprint = excluded.capture_fingerprint",
                (filename, payload_json, fingerprint.get("mtime_ns"), fingerprint.get("size"), revision, sidecars, fingerprint_json),
            )
            if owns_connection:
                self._prune_handshake_changes(connection)
                connection.commit()
            return revision
        except Exception:
            if owns_connection and connection is not None:
                connection.rollback()
            logging.exception("[pwnagotchlink] failed recording handshake upsert")
            if not owns_connection:
                raise
            return None
        finally:
            if owns_connection and connection is not None:
                connection.close()

    def _record_handshake_delete(self, filename, connection=None):
        with self._handshake_sync_lock:
            return self._record_handshake_delete_locked(filename, connection=connection)

    def _record_handshake_delete_locked(self, filename, connection=None):
        """Remove one indexed handshake and append a deletion tombstone."""
        filename = os.path.basename(str(filename or ""))
        if not filename:
            return None
        owns_connection = connection is None
        try:
            if owns_connection:
                connection = self._open_handshake_sync_store()
            existing = connection.execute(
                "SELECT filename FROM handshake_index WHERE filename = ?",
                (filename,),
            ).fetchone()
            if existing is None:
                return None
            cursor = connection.execute(
                "INSERT INTO handshake_changes(operation, filename, payload_json, created_at) "
                "VALUES('delete', ?, NULL, ?)",
                (filename, self._now_ts()),
            )
            connection.execute("DELETE FROM handshake_index WHERE filename = ?", (filename,))
            if owns_connection:
                self._prune_handshake_changes(connection)
                connection.commit()
            return int(cursor.lastrowid)
        except Exception:
            if owns_connection and connection is not None:
                connection.rollback()
            logging.exception("[pwnagotchlink] failed recording handshake deletion")
            if not owns_connection:
                raise
            return None
        finally:
            if owns_connection and connection is not None:
                connection.close()

    def _prune_handshake_changes(self, connection):
        """Bound journal growth; stale mobile cursors will request a full snapshot."""
        row = connection.execute(
            "SELECT COALESCE(MAX(revision), 0) AS revision FROM handshake_changes"
        ).fetchone()
        cutoff = int(row["revision"]) - self.HANDSHAKE_CHANGES_RETENTION
        if cutoff > 0:
            connection.execute("DELETE FROM handshake_changes WHERE revision <= ?", (cutoff,))

    def _schedule_handshake_reconciliation(self):
        """Keep disk/SQLite reconciliation off the SSE generator and its heartbeat deadlines."""
        with self._lock:
            now = time.monotonic()
            if self._handshake_reconcile_running or now < self._next_handshake_reconcile_at:
                return
            self._handshake_reconcile_running = True
            self._next_handshake_reconcile_at = now + self.HANDSHAKE_RECONCILE_INTERVAL

        def reconcile():
            try:
                self._synchronize_handshake_index()
            except Exception:
                logging.exception("[pwnagotchlink] background handshake reconciliation failed")
            finally:
                with self._lock:
                    self._handshake_reconcile_running = False

        worker = threading.Thread(target=reconcile, name="HandshakeReconcile", daemon=True)
        try:
            worker.start()
        except Exception:
            with self._lock:
                self._handshake_reconcile_running = False
            raise

    def _synchronize_handshake_index(self, force=False, wait=False):
        """Analyze outside SQLite/live locks; serialize only the short commit phase."""
        if not self._handshake_reconcile_lock.acquire(blocking=wait):
            with closing(self._open_handshake_sync_store()) as connection:
                ready = self._sync_state_value(connection, "handshake_last_reconcile_at") is not None
            if force or not ready:
                raise RuntimeError("handshake reconciliation is already running")
            return
        updated_captures = []
        started = time.monotonic()
        scanned = 0
        analyzed = 0
        upserts = 0
        deletions = 0
        logging.debug("[pwnagotchlink] handshake reconciliation acquired force=%s", force)
        try:
            handshake_dir = self._get_handshakes_dir()
            with closing(self._open_handshake_sync_store()) as connection, connection:
                connection.execute("BEGIN")
                previous_fingerprint = self._sync_state_value(connection, "handshake_dir_fingerprint")
                last_reconcile_at = self._safe_int(self._sync_state_value(connection, "handshake_last_reconcile_at")) or 0
                metadata_needs_upgrade = self._sync_state_value(connection, "capture_metadata_version") != "2"
                previous_pot = set(json.loads(self._sync_state_value(connection, "potfile_bssids") or "[]"))
            pot_index = self._load_potfile_index()
            fingerprint_json = json.dumps(self._path_fingerprint(handshake_dir), sort_keys=True)
            scan = (force or fingerprint_json != previous_fingerprint or metadata_needs_upgrade
                    or self._now_ts() - last_reconcile_at >= self.HANDSHAKE_RECONCILE_INTERVAL)
            if not scan and pot_index == previous_pot:
                return
            previous = {}
            if scan:
                with closing(self._open_handshake_sync_store()) as connection:
                    previous = {row["filename"]: dict(row) for row in connection.execute("SELECT * FROM handshake_index")}
            disk_filenames = set()
            prepared = []
            dirty = False
            if scan:
                for scanned, capture_path in enumerate(self._capture_paths(handshake_dir), 1):
                    if scanned % 25 == 0:
                        logging.debug("[pwnagotchlink] reconciliation progress scanned=%d analyzed=%d elapsed=%.2fs",
                                     scanned, analyzed, time.monotonic() - started)
                    filename = os.path.basename(capture_path)
                    disk_filenames.add(filename)
                    fingerprint = self._path_fingerprint(capture_path) or {}
                    sidecars = self._handshake_sidecar_fingerprint(capture_path)
                    old = previous.get(filename)
                    if (not force and not metadata_needs_upgrade and old is not None
                            and old["capture_fingerprint"] == json.dumps(fingerprint, sort_keys=True)
                            and old["sidecar_fingerprint"] == sidecars):
                        continue
                    try:
                        analyzed += 1
                        item = self._build_handshake_entry(capture_path, pot_index)
                        if item is not None:
                            prepared.append((item, fingerprint, sidecars))
                    except FileNotFoundError:
                        dirty = True  # Capture removed while scanning; recheck the directory next time.

            with self._handshake_sync_lock, closing(self._open_handshake_sync_store()) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                # Read current rows: a GPS POST may have committed while analysis was running.
                pot_rows = connection.execute("SELECT * FROM handshake_index").fetchall() if pot_index != previous_pot else []
                for row in pot_rows:
                    item = json.loads(row["payload_json"])
                    known = self._normalize_mac(item.get("bssid")) in pot_index
                    if bool(item.get("key_known")) != known:
                        item["key_known"] = known
                        revision = self._record_handshake_upsert(item, connection=connection,
                            capture_fingerprint=json.loads(row["capture_fingerprint"]) if row["capture_fingerprint"] else {},
                            sidecar_fingerprint=row["sidecar_fingerprint"])
                        upserts += bool(revision)
                self._set_sync_state_value(connection, "potfile_bssids", json.dumps(sorted(pot_index)))
                for item, fingerprint, sidecars in prepared:
                    capture_path = os.path.join(handshake_dir, item["filename"])
                    if (fingerprint != (self._path_fingerprint(capture_path) or {})
                            or sidecars != self._handshake_sidecar_fingerprint(capture_path)):
                        dirty = True
                        continue
                    revision = self._record_handshake_upsert(item, connection=connection,
                        capture_fingerprint=fingerprint, sidecar_fingerprint=sidecars)
                    upserts += bool(revision)
                    if revision and item["filename"] in previous:
                        updated_captures.append(item["filename"])
                if scan:
                    for row in connection.execute("SELECT filename FROM handshake_index").fetchall():
                        filename = row["filename"]
                        path = os.path.join(handshake_dir, filename)
                        replaced = (filename not in disk_filenames and filename in previous
                                    and self._capture_stem(filename) + ".pcapng" in disk_filenames)
                        if replaced or not os.path.isfile(path):
                            deletions += bool(self._record_handshake_delete(filename, connection=connection))
                    self._set_sync_state_value(connection, "handshake_dir_fingerprint", "dirty" if dirty else fingerprint_json)
                    self._set_sync_state_value(connection, "handshake_last_reconcile_at", self._now_ts())
                    self._set_sync_state_value(connection, "capture_metadata_version", "2")
                self._prune_handshake_changes(connection)
            if upserts or deletions:
                logging.info("[pwnagotchlink] handshake index updated: upserts=%d deleted=%d scanned=%d elapsed=%.2fs",
                             upserts, deletions, scanned, time.monotonic() - started)
            for filename in updated_captures:
                self._broadcast_event("handshake_updated", {"filename": filename})
        finally:
            self._handshake_reconcile_lock.release()
            logging.debug("[pwnagotchlink] reconciliation released scanned=%d analyzed=%d elapsed=%.2fs",
                         scanned, analyzed, time.monotonic() - started)

    def _handshake_snapshot(self, force=False, wait=False):
        """Read entries and their cursor from one SQLite snapshot; never fake an empty success."""
        if wait:
            self._synchronize_handshake_index(force=force, wait=True)
        else:
            self._synchronize_handshake_index(force=force)
        with closing(self._open_handshake_sync_store()) as connection, connection:
            connection.execute("BEGIN")
            rows = connection.execute("SELECT payload_json FROM handshake_index").fetchall()
            cursor = int(connection.execute("SELECT COALESCE(MAX(revision), 0) FROM handshake_changes").fetchone()[0])
            generation = self._sync_state_value(connection, "sync_generation")
        handshakes = [json.loads(row["payload_json"]) for row in rows]
        handshakes.sort(key=lambda item: (item.get("captured_at") or 0, item.get("filename") or ""), reverse=True)
        return handshakes, cursor, generation

    def _prepare_handshake_snapshot(self, token, force):
        """One background preparation; HTTP requests only poll its result."""
        with self._lock:
            if token in self._handshake_snapshots:
                return None
            job = self._handshake_snapshot_job
            if token and (not job or token != job["token"]):
                return self._json_response({"ok": False, "error": "snapshot_expired"}), 410
            if job and job["error"] and token:
                return self._json_response({"ok": False, "error": "sync_store_unavailable"}), 503
            if not job or job["error"]:
                token = uuid.uuid4().hex
                job = {"token": token, "error": False}
                self._handshake_snapshot_job = job

                def prepare():
                    started = time.monotonic()
                    logging.info("[pwnagotchlink] full-sync preparation started force=%s", force)
                    try:
                        handshakes, cursor, generation = self._handshake_snapshot(force=force, wait=True)
                        with self._lock:
                            while len(self._handshake_snapshots) >= 2:
                                del self._handshake_snapshots[next(iter(self._handshake_snapshots))]
                            self._handshake_snapshots[token] = (time.monotonic() + 300, handshakes, cursor, generation)
                            self._handshake_snapshot_job = None
                        logging.info("[pwnagotchlink] full-sync preparation finished files=%d elapsed=%.2fs", len(handshakes), time.monotonic() - started)
                    except Exception:
                        logging.exception("[pwnagotchlink] full-sync preparation failed")
                        with self._lock:
                            job["error"] = True
                try:
                    threading.Thread(target=prepare, name="HandshakeSnapshot", daemon=True).start()
                except Exception:
                    job["error"] = True
                    raise
            token = job["token"]
        return self._json_response({"ok": True, "preparing": True, "handshakes": [], "snapshot_token": token}), 202

    def _handle_handshake_snapshot_page(self, request):
        """Freeze a full snapshot once, then serve small slices without rescanning."""
        limit = self._safe_int(self._request_arg(request, "limit"))
        offset = self._safe_int(self._request_arg(request, "offset") or 0)
        token = self._request_arg(request, "snapshot_token")
        started = time.monotonic()
        logging.debug("[pwnagotchlink] full-sync request offset=%s limit=%s continuation=%s", offset, limit, bool(token))
        if limit is None or not 1 <= limit <= 200 or offset is None or offset < 0:
            return self._json_response({"ok": False, "error": "invalid_page"}), 400
        if str(self._request_arg(request, "prepare") or "").lower() == "true":
            force = str(self._request_arg(request, "force") or "").lower() in ("1", "true", "yes")
            preparing = self._prepare_handshake_snapshot(token, force)
            if preparing is not None:
                return preparing
        with self._lock:
            now = time.monotonic()
            self._handshake_snapshots = {
                key: value for key, value in self._handshake_snapshots.items() if value[0] > now
            }
            snapshot = self._handshake_snapshots.get(token)
        if token and snapshot is None:
            logging.warning("[pwnagotchlink] full-sync snapshot expired; restart required offset=%s", offset)
            return self._json_response({"ok": False, "error": "snapshot_expired"}), 410
        if not token:
            if offset != 0:
                return self._json_response({"ok": False, "error": "snapshot_required"}), 400
            force = str(self._request_arg(request, "force") or "").lower() in ("1", "true", "yes")
            try:
                handshakes, cursor, generation = self._handshake_snapshot(force=force)
            except Exception:
                logging.exception("[pwnagotchlink] handshake snapshot unavailable")
                return self._json_response({"ok": False, "error": "sync_store_unavailable"}), 503
            logging.info("[pwnagotchlink] full-sync snapshot ready files=%d unique_ids=%d cursor=%s elapsed=%.3fs",
                         len(handshakes), len({item.get("id") for item in handshakes}), cursor, time.monotonic() - started)
            token = uuid.uuid4().hex
            snapshot = (time.monotonic() + 300, handshakes, cursor, generation)
            with self._lock:
                # Only one phone is paired; retain at most two recent import attempts.
                while len(self._handshake_snapshots) >= 2:
                    del self._handshake_snapshots[next(iter(self._handshake_snapshots))]
                self._handshake_snapshots[token] = snapshot
        _, handshakes, cursor, generation = snapshot
        total = len(handshakes)
        if offset > total:
            return self._json_response({"ok": False, "error": "invalid_page"}), 400
        page = handshakes[offset:offset + limit]
        logging.debug("[pwnagotchlink] full-sync page offset=%d count=%d total=%d more=%s cursor=%s elapsed=%.3fs",
                     offset, len(page), total, offset + len(page) < total, cursor, time.monotonic() - started)
        if offset + len(page) == total:
            logging.info("[pwnagotchlink] full-sync last page served: files=%d cursor=%s", total, cursor)
        return self._json_response({
            "ok": True, "handshakes": page, "sync_cursor": cursor, "sync_generation": generation,
            "snapshot_token": token, "total": total, "offset": offset,
            "has_more": offset + len(page) < total,
        }), 200

    def _list_handshakes(self, force=False):
        return self._handshake_snapshot(force=force)[0]

    def _handle_handshake_changes(self, request):
        """Return durable upsert/delete changes after the mobile client's cursor."""
        if self._request_method(request) != "GET":
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
        cursor = self._safe_int(self._request_arg(request, "cursor"))
        limit = self._safe_int(self._request_arg(request, "limit"))
        cursor = max(0, cursor or 0)
        limit = max(1, min(limit or self.HANDSHAKE_CHANGES_DEFAULT_LIMIT, self.HANDSHAKE_CHANGES_MAX_LIMIT))
        try:
            self._synchronize_handshake_index(force=False)
            with closing(self._open_handshake_sync_store()) as connection, connection:
                connection.execute("BEGIN")
                bounds = connection.execute(
                    "SELECT COALESCE(MIN(revision), 0) AS min_revision, "
                    "COALESCE(MAX(revision), 0) AS max_revision FROM handshake_changes"
                ).fetchone()
                min_revision = int(bounds["min_revision"])
                max_revision = int(bounds["max_revision"])
                generation = self._sync_state_value(connection, "sync_generation")
                cursor_is_pruned = min_revision > 0 and cursor < min_revision - 1
                reset_required = cursor != 0 and (cursor > max_revision or cursor_is_pruned)
                if cursor == 0 and min_revision > 1:
                    reset_required = True
                rows = [] if reset_required else connection.execute(
                    "SELECT revision, operation, filename, payload_json FROM handshake_changes "
                    "WHERE revision > ? ORDER BY revision ASC LIMIT ?",
                    (cursor, limit + 1),
                ).fetchall()

            has_more = len(rows) > limit
            rows = rows[:limit]
            changes = []
            for row in rows:
                change = {
                    "revision": int(row["revision"]),
                    "operation": row["operation"],
                    "filename": row["filename"],
                }
                if row["payload_json"]:
                    change["handshake"] = json.loads(row["payload_json"])
                changes.append(change)
            next_cursor = int(rows[-1]["revision"]) if rows else cursor
            return self._json_response({
                "ok": True,
                "changes": changes,
                "next_cursor": next_cursor,
                "has_more": has_more,
                "reset_required": reset_required,
                "sync_generation": generation,
            }), 200
        except Exception:
            logging.exception("[pwnagotchlink] failed reading handshake changes")
            return self._json_response({"ok": False, "error": "sync_store_unavailable"}), 503

    def _get_handshake_by_filename(self, filename, analyze_capture=True):
        """Build a single handshake entry using the same schema as the list endpoint."""
        pcap_path, _, error_response = self._resolve_handshake_filename(filename)
        if error_response is not None:
            return None, error_response

        try:
            handshake = self._build_handshake_entry(
                pcap_path,
                set(self._potfile_cache_bssids or ()), analyze_capture=analyze_capture,
            )
        except Exception:
            logging.exception(
                "[pwnagotchlink] failed to build handshake entry for %s",
                pcap_path,
            )
            return None, (self._json_response({
                "ok": False,
                "error": "internal_error",
                "message": "failed to build handshake entry",
            }), 500)

        if handshake is None:
            return None, (self._json_response({
                "ok": False,
                "error": "handshake_not_found",
                "filename": filename,
            }), 404)

        return handshake, None

    def _build_handshake_entry(self, pcap_path, pot_index, analyze_capture=True):
        """Serialize one pcap capture into the API handshake representation."""
        stat_result = os.stat(pcap_path)
        filename = os.path.basename(pcap_path)
        remote_slug, _ = os.path.splitext(filename)

        sidecar_meta = self._read_json_file(self._meta_path_for_pcap(pcap_path)) or {}
        filename_info = self._parse_handshake_filename(filename)

        ssid = self._coalesce(
            sidecar_meta.get("ssid"),
            sidecar_meta.get("hostname"),
            sidecar_meta.get("ap_name"),
            sidecar_meta.get("access_point"),
            filename_info.get("ssid"),
        )
        if not isinstance(ssid, str):
            ssid = filename_info.get("ssid")

        bssid = self._normalize_first_mac(
            sidecar_meta.get("bssid"),
            sidecar_meta.get("ap_mac"),
            sidecar_meta.get("mac"),
            sidecar_meta.get("addr"),
            sidecar_meta.get("ap"),
            filename_info.get("bssid"),
        )

        client_mac = self._normalize_first_mac(
            sidecar_meta.get("client_mac"),
            sidecar_meta.get("station"),
            sidecar_meta.get("sta_mac"),
        )

        channel = self._safe_int(self._coalesce(
            sidecar_meta.get("channel"),
            sidecar_meta.get("ch"),
        ))
        capture = self._capture_metadata(pcap_path, cached_only=not analyze_capture)
        if channel is None and capture:
            channel = self._capture_channel(capture.get("frequency_mhz"))

        captured_at = self._safe_float(sidecar_meta.get("captured_at"))
        if captured_at is None:
            captured_at = stat_result.st_mtime

        session = self._safe_int(sidecar_meta.get("session"))
        gps = self._read_handshake_gps(pcap_path, captured_at)
        key_info = self._lookup_key_known(
            pot_index=pot_index,
            ssid=ssid,
            bssid=bssid,
        )

        stable_id = self._build_handshake_id(
            remote_slug=remote_slug,
            stat_result=stat_result,
        )

        handshake = {
            "id": stable_id,
            "remote_slug": remote_slug,
            "filename": filename,
            "ssid": ssid,
            "bssid": bssid,
            "client_mac": client_mac,
            "captured_at": captured_at,
            "channel": channel,
            "gps": gps,
            "key_known": key_info.get("key_known", False),
            "file_size": int(stat_result.st_size),
            "session": session,
        }
        if capture:
            handshake["capture"] = capture
        return handshake

    def _capture_metadata(self, capture_path, cached_only=False):
        """Keep the cache lock out of file I/O and bounded packet analysis."""
        fingerprint = self._path_fingerprint(capture_path)
        with self._capture_metadata_lock:
            cached = self._capture_metadata_cache.get(capture_path)
            if cached is not None and cached[0] == fingerprint:
                self._capture_metadata_cache.move_to_end(capture_path)
                return dict(cached[1]) if cached[1] else None
        if cached_only:
            return None
        try:
            with open(capture_path, "rb") as capture_file:
                data = capture_file.read(self.CAPTURE_ANALYSIS_MAX_BYTES + 1)
            truncated = len(data) > self.CAPTURE_ANALYSIS_MAX_BYTES
            data = data[:self.CAPTURE_ANALYSIS_MAX_BYTES]
            signature = (hashlib.sha256(data).digest(), truncated)
            if cached is not None and len(cached) > 2 and cached[2] == signature:
                metadata = cached[1]
            else:
                metadata = self._parse_capture_metadata(data, truncated)
        except (OSError, ValueError, struct.error):
            logging.debug("[pwnagotchlink] capture metadata unavailable: %s", capture_path, exc_info=True)
            metadata = None
            signature = None
        if fingerprint == self._path_fingerprint(capture_path):
            with self._capture_metadata_lock:
                self._capture_metadata_cache[capture_path] = (fingerprint, metadata, signature)
                self._capture_metadata_cache.move_to_end(capture_path)
                while len(self._capture_metadata_cache) > self.CAPTURE_METADATA_CACHE_SIZE:
                    self._capture_metadata_cache.popitem(last=False)
        return dict(metadata) if metadata else None

    def _parse_capture_metadata(self, data, truncated=False):
        """Read PCAP/PCAPNG headers and packet summaries without exporting frames."""
        magic = data[:4]
        pcap_formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1000000), b"\xa1\xb2\xc3\xd4": (">", 1000000),
            b"\x4d\x3c\xb2\xa1": ("<", 1000000000), b"\xa1\xb2\x3c\x4d": (">", 1000000000),
        }
        if magic != b"\x0a\x0d\x0d\x0a" and magic not in pcap_formats:
            return None
        metadata = {"format": "pcapng" if magic == b"\x0a\x0d\x0d\x0a" else "pcap"}
        summary = {"count": 0, "timestamps": [], "interfaces": [], "link_types": set(), "radio_samples": 0, "untimed": False}
        offset = 0
        blocks = 0
        endian = None
        interfaces = []
        if magic in pcap_formats:
            if len(data) < 24:
                return None
            endian, resolution = pcap_formats[magic]
            link_type = struct.unpack_from(endian + "I", data, 20)[0] & 0xffff
            summary["link_types"].add(link_type)
            offset = 24
        while offset < len(data) and blocks < self.CAPTURE_ANALYSIS_MAX_BLOCKS:
            blocks += 1
            if metadata["format"] == "pcap":
                if len(data) - offset < 16:
                    break
                seconds, fraction, caplen, _ = struct.unpack_from(endian + "IIII", data, offset)
                end = offset + 16 + caplen
                if end > len(data):
                    break
                self._summarize_capture_packet(
                    data[offset + 16:end], link_type, seconds + fraction / resolution, metadata, summary
                )
            else:
                if len(data) - offset < 12:
                    break
                section_header = data[offset:offset + 4] == b"\x0a\x0d\x0d\x0a"
                if section_header:
                    byte_order = data[offset + 8:offset + 12]
                    endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(byte_order)
                if endian is None:
                    break
                block_type, length = struct.unpack_from(endian + "II", data, offset)
                end = offset + length
                if length < 12 or length % 4 or end > len(data):
                    break
                if struct.unpack_from(endian + "I", data, end - 4)[0] != length:
                    break
                body = data[offset + 8:end - 4]
                if section_header:
                    if len(body) < 16:
                        break
                    interfaces = []
                    options = self._pcapng_options(body[16:], endian)
                    for code, key in ((2, "hardware"), (3, "operating_system"), (4, "application")):
                        value = self._capture_text(options.get(code))
                        if value:
                            metadata.setdefault(key, value)
                elif block_type == 1:
                    if len(body) < 8:
                        break
                    link_type = struct.unpack_from(endian + "H", body)[0]
                    options = self._pcapng_options(body[8:], endian)
                    resolution_byte = options.get(9, b"\x06")
                    exponent = resolution_byte[0] if resolution_byte else 6
                    resolution = (2 if exponent & 0x80 else 10) ** (exponent & 0x7f)
                    time_offset = options.get(14, b"")
                    time_offset = struct.unpack(endian + "q", time_offset)[0] if len(time_offset) == 8 else 0
                    interfaces.append((link_type, resolution, time_offset))
                    summary["link_types"].add(link_type)
                    name = self._capture_text(options.get(2))
                    if name and name not in summary["interfaces"] and len(summary["interfaces"]) < 16:
                        summary["interfaces"].append(name)
                elif block_type in (2, 6):
                    if len(body) < 20:
                        break
                    interface_id = struct.unpack_from(endian + ("H" if block_type == 2 else "I"), body)[0]
                    high, low, caplen, _ = struct.unpack_from(endian + "IIII", body, 4)
                    if interface_id >= len(interfaces) or caplen > len(body) - 20:
                        break
                    link_type, resolution, time_offset = interfaces[interface_id]
                    timestamp = ((high << 32) | low) / resolution + time_offset
                    self._summarize_capture_packet(body[20:20 + caplen], link_type, timestamp, metadata, summary)
                elif block_type == 3:
                    if len(body) < 4 or not interfaces:
                        break
                    # Simple Packet Blocks have no timestamp.
                    summary["count"] += 1
                    summary["untimed"] = True
            offset = end
        partial = truncated or offset < len(data)
        metadata["analysis_truncated"] = partial
        metadata["analyzed_packet_count" if partial else "packet_count"] = summary["count"]
        if summary["timestamps"] and not summary["untimed"]:
            first, last = summary["timestamps"]
            metadata["first_packet_at"] = first
            if not partial:
                metadata["last_packet_at"] = last
                metadata["duration_seconds"] = round(last - first, 6)
        if summary["interfaces"]:
            metadata["interface_names"] = summary["interfaces"]
        if summary["link_types"]:
            metadata["link_types"] = sorted(summary["link_types"])
        return metadata

    def _pcapng_options(self, data, endian):
        """Read only recognized standard options; never return comments/secrets."""
        options = {}
        offset = 0
        while offset + 4 <= len(data):
            code, size = struct.unpack_from(endian + "HH", data, offset)
            offset += 4
            if code == 0 or offset + size > len(data):
                break
            if code in (2, 3, 4, 9, 14) and size <= 512:
                options.setdefault(code, data[offset:offset + size])
            offset += (size + 3) & ~3
        return options

    def _capture_text(self, value):
        if not value:
            return None
        return "".join(char for char in value.decode("utf-8", errors="replace") if char.isprintable()).strip()[:256] or None

    def _summarize_capture_packet(self, raw, link_type, timestamp, metadata, summary):
        summary["count"] += 1
        if timestamp > 0:
            if not summary["timestamps"]:
                summary["timestamps"] = [timestamp, timestamp]
            else:
                summary["timestamps"][0] = min(summary["timestamps"][0], timestamp)
                summary["timestamps"][1] = max(summary["timestamps"][1], timestamp)
        # Pwnagotchi already ships Scapy; keep it optional on minimal installs.
        if summary["radio_samples"] >= 64 or link_type not in (105, 127):
            return
        summary["radio_samples"] += 1
        try:
            from scapy.layers.dot11 import Dot11, Dot11Beacon, RadioTap
            packet = RadioTap(raw) if link_type == 127 else Dot11(raw)
            if packet.haslayer(RadioTap):
                radio = packet[RadioTap]
                frequency = self._safe_int(radio.ChannelFrequency)
                signal = self._safe_int(radio.dBm_AntSignal)
                if frequency and 2400 <= frequency <= 7125:
                    metadata.setdefault("frequency_mhz", frequency)
                if signal is not None and -127 <= signal <= 0:
                    metadata.setdefault("signal_dbm", signal)
            if packet.haslayer(Dot11Beacon):
                security = packet[Dot11Beacon].network_stats().get("crypto")
                if security:
                    metadata.setdefault("security", sorted(str(item) for item in security))
        except ImportError:
            summary["radio_samples"] = 64
        except Exception:
            # A malformed/unsupported frame must not break list/SSE delivery.
            pass

    def _capture_channel(self, frequency):
        if frequency is None:
            return None
        if frequency == 2484:
            return 14
        if 2412 <= frequency <= 2472:
            return (frequency - 2407) // 5
        if 5000 <= frequency <= 5895:
            return (frequency - 5000) // 5
        if frequency == 5935:
            return 2
        if 5955 <= frequency <= 7115:
            return (frequency - 5950) // 5
        return None

    def _write_handshake_meta(self, filename, access_point, client_station):
        """Persist capture metadata used later to enrich handshake listings."""
        pcap_path = filename
        if not pcap_path:
            return

        if not os.path.isabs(pcap_path):
            pcap_path = os.path.join(self._get_handshakes_dir(), pcap_path)

        meta_path = self._meta_path_for_pcap(pcap_path)
        filename_only = os.path.basename(pcap_path)
        filename_info = self._parse_handshake_filename(filename_only)

        ssid = self._coalesce(
            self._extract_ap_ssid(access_point),
            filename_info.get("ssid"),
        )
        bssid = self._normalize_first_mac(
            self._extract_ap_bssid(access_point),
            filename_info.get("bssid"),
        )
        client_mac = self._normalize_first_mac(self._extract_station_mac(client_station))
        channel = self._safe_int(self._extract_ap_channel(access_point))

        previous = self._read_json_file(meta_path) or {}
        payload = {
            "version": 1,
            "session": self._session_id,
            "captured_at": time.time(),
            "filename": filename_only,
            "ssid": ssid,
            "bssid": bssid,
            "client_mac": client_mac,
            "channel": channel,
        }

        payload = {key: value if value is not None else previous.get(key) for key, value in payload.items()}
        temporary = None
        try:
            meta_dir = os.path.dirname(meta_path) or "."
            descriptor, temporary = tempfile.mkstemp(prefix=".pwnagotchlink-meta-", dir=meta_dir)
            with os.fdopen(descriptor, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            try:
                mode = stat.S_IMODE(os.stat(meta_path).st_mode)
            except OSError:
                # Match the private default of mkstemp/GPS sidecars instead of
                # exposing capture metadata through a permissive chmod.
                mode = 0o600
            os.chmod(temporary, mode)
            os.replace(temporary, meta_path)
            temporary = None
            logging.info("[pwnagotchlink] handshake metadata written: filename=%s session=%s captured_at=%.3f",
                         filename_only, payload["session"], payload["captured_at"])
        except Exception:
            logging.exception("[pwnagotchlink] failed writing meta file %s", meta_path)
        finally:
            if temporary is not None and os.path.exists(temporary):
                try:
                    os.unlink(temporary)
                except OSError:
                    logging.debug("[pwnagotchlink] failed removing meta temp file %s", temporary, exc_info=True)

    def _capture_stem(self, path):
        """Strip either supported capture suffix without changing the stable slug."""
        return os.path.splitext(path)[0] if path.endswith(self.CAPTURE_EXTENSIONS) else path

    def _capture_paths(self, directory):
        """Expose one logical capture per stem, preferring PCAPNG in mixed folders."""
        captures = {}
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name.endswith(self.CAPTURE_EXTENSIONS) and entry.is_file(follow_symlinks=False):
                    stem = self._capture_stem(entry.name)
                    if stem not in captures or entry.name.endswith(".pcapng"):
                        captures[stem] = entry.path
        return sorted(captures.values())

    def _capture_mimetype(self, path):
        """Detect the container from bytes, including historic mislabeled captures."""
        with open(path, "rb") as capture:
            magic = capture.read(4)
        return "application/x-pcapng" if magic == b"\x0a\x0d\x0d\x0a" else "application/vnd.tcpdump.pcap"

    def _meta_path_for_pcap(self, pcap_path):
        """Return the metadata sidecar path associated with a pcap file."""
        return self._capture_stem(pcap_path) + self.META_SUFFIX

    def _gps_path_for_pcap(self, pcap_path):
        """Return the GPS sidecar path associated with a pcap file."""
        return self._capture_stem(pcap_path) + self.GPS_SUFFIX

    def _build_handshake_id(self, remote_slug, stat_result=None):
        """Build the stable handshake identifier exposed to the mobile app."""
        parsed = self._parse_handshake_filename(remote_slug + ".pcap")
        bssid = parsed.get("bssid")
    
        if bssid:
            return bssid.replace(":", "")

        base = os.path.basename(remote_slug)
        compact = base.replace(":", "").replace("-", "").lower()

        if re.match(r"^[0-9a-f]{12}$", compact):
            return compact

        return hashlib.sha1(base.encode("utf-8")).hexdigest()[:16]

    def _parse_handshake_filename(self, filename):
        """Extract SSID and BSSID information encoded in a handshake filename."""
        if not filename:
            return {"ssid": None, "bssid": None}

        base = os.path.splitext(os.path.basename(filename))[0]
        m = re.match(r"^(?P<ssid>.+)_(?P<bssid>[0-9A-Fa-f]{12})$", base)
        if not m:
            return {"ssid": None, "bssid": None}

        ssid = (m.group("ssid") or "").strip() or None
        bssid = self._normalize_mac(m.group("bssid"))

        if ssid == "hidden":
            ssid = None

        return {"ssid": ssid, "bssid": bssid}

    def _read_json_file(self, path):
        """Handshake sidecars are optional objects, with a bounded read even if another plugin wrote a bad file."""
        try:
            with open(path, "rb") as source:
                data = source.read(256 * 1024 + 1)
            if len(data) > 256 * 1024:
                return None
            def finite_float(value):
                number = float(value)
                return number if math.isfinite(number) else None
            value = json.loads(data, parse_float=finite_float, parse_constant=lambda _: None)
            return value if isinstance(value, dict) else None
        except (OSError, ValueError, UnicodeError):
            logging.debug("[pwnagotchlink] failed to read json file %s", path, exc_info=True)
            return None

    def _normalize_gps_payload(self, gps_payload):
        """Normalize supported GPS payload shapes to the API GPS schema."""
        if not isinstance(gps_payload, dict) or not gps_payload:
            return None

        lat = self._safe_float(self._coalesce(
            gps_payload.get("lat"),
            gps_payload.get("latitude"),
            gps_payload.get("Latitude"),
        ))
        lon = self._safe_float(self._coalesce(
            gps_payload.get("lon"),
            gps_payload.get("lng"),
            gps_payload.get("longitude"),
            gps_payload.get("Longitude"),
        ))
        alt = self._safe_float(self._coalesce(
            gps_payload.get("alt"),
            gps_payload.get("altitude"),
            gps_payload.get("Altitude"),
        ))
        accuracy = self._safe_float(self._coalesce(
            gps_payload.get("accuracy"),
            gps_payload.get("Accuracy"),
        ))
        timestamp = self._coalesce(
            gps_payload.get("timestamp"),
            gps_payload.get("Timestamp"),
            gps_payload.get("time"),
            gps_payload.get("Time"),
        )

        raw_lat = self._coalesce(gps_payload.get("lat"), gps_payload.get("latitude"), gps_payload.get("Latitude"))
        raw_lon = self._coalesce(gps_payload.get("lon"), gps_payload.get("lng"),
                                 gps_payload.get("longitude"), gps_payload.get("Longitude"))
        if (isinstance(raw_lat, bool) or isinstance(raw_lon, bool)
                or lat is None or lon is None or not math.isfinite(lat) or not math.isfinite(lon)
                or not -90 <= lat <= 90 or not -180 <= lon <= 180):
            return None
        if (isinstance(self._coalesce(gps_payload.get("accuracy"), gps_payload.get("Accuracy")), bool)
                or (accuracy is not None and (not math.isfinite(accuracy) or accuracy < 0))):
            return None
        if (isinstance(self._coalesce(gps_payload.get("alt"), gps_payload.get("altitude"), gps_payload.get("Altitude")), bool)
                or (alt is not None and not math.isfinite(alt))):
            return None

        result = {
            "latitude": lat,
            "longitude": lon,
            "altitude": alt,
            "accuracy": accuracy,
            "timestamp": (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))
                          if isinstance(timestamp, (int, float)) and not isinstance(timestamp, bool)
                          and math.isfinite(timestamp) and 0 <= timestamp <= 253402300799
                          else (timestamp.strip() if isinstance(timestamp, str) else None)),
        }
        if gps_payload.get("source") in ("iphone", "bettercap", "manual"):
            result["source"] = gps_payload["source"]
        for key in ("received_at", "vertical_accuracy"):
            value = gps_payload.get(key)
            if (isinstance(value, (int, float)) and not isinstance(value, bool)
                    and math.isfinite(value) and value >= 0):
                result[key] = value
        return result

    def _gps_payload_for_sidecar(self, gps):
        """Convert normalized GPS data to the persisted sidecar format."""
        payload = {
            "Latitude": gps.get("latitude"),
            "Longitude": gps.get("longitude"),
            "Altitude": gps.get("altitude"),
            "Accuracy": gps.get("accuracy"),
            "Timestamp": gps["timestamp"],
            **{key: gps[key] for key in ("source", "received_at", "vertical_accuracy") if key in gps},
        }
        return {key: value for key, value in payload.items() if value is not None}

    def _load_potfile_index(self):
        """Cache only BSSIDs in memory; never hold a SQLite writer while reading the potfile."""
        with self._potfile_cache_lock:
            potfile_path = self._get_potfile_path()
            fingerprint = self._path_fingerprint(potfile_path)
            fingerprint_json = json.dumps(fingerprint, sort_keys=True)
            if fingerprint_json == self._potfile_cache_fingerprint and self._potfile_cache_bssids is not None:
                return set(self._potfile_cache_bssids)
            try:
                bssids = set()
                if fingerprint is not None:
                    logging.info("[pwnagotchlink] potfile changed; rescanning %s", potfile_path)
                    with open(potfile_path, "r", encoding="utf-8", errors="replace") as source:
                        for line in source:
                            parsed = self._parse_potfile_line(line)
                            if parsed is not None and parsed.get("bssid"):
                                bssids.add(parsed["bssid"])
                # A concurrent append must trigger another read, rather than freeze a partial cache.
                self._potfile_cache_fingerprint = fingerprint_json if fingerprint == self._path_fingerprint(potfile_path) else None
                self._potfile_cache_bssids = bssids
                return set(bssids)
            except OSError:
                logging.exception("[pwnagotchlink] failed reading potfile")
                return set(self._potfile_cache_bssids or ())

    def _parse_potfile_line(self, line):
        """Parse one potfile line into a lookup record when possible."""
        raw = (line or "").strip()
        if not raw or ":" not in raw:
            return None

        parts = raw.split(":")
        if len(parts) >= 4:
            bssid = self._normalize_mac(parts[0])
            client_mac = self._normalize_mac(parts[1])
            ssid = ":".join(parts[2:-1]).strip() or None
            has_key = bool(parts[-1].strip())

            if has_key:
                return {
                    "bssid": bssid,
                    "client_mac": client_mac,
                    "ssid": ssid,
                }

        return None

    def _lookup_key_known(self, pot_index, ssid=None, bssid=None):
        """Resolve whether a cracked network key exists for a handshake using its BSSID."""
        if not pot_index:
            return {
                "key_known": False,
            }

        norm_bssid = self._normalize_mac(bssid)

        if not norm_bssid:
            return {
                "key_known": False,
            }

        if isinstance(pot_index, set):
            return {"key_known": norm_bssid in pot_index}

        for entry in pot_index:
            entry_bssid = self._normalize_mac(entry.get("bssid"))
            if norm_bssid and entry_bssid and norm_bssid == entry_bssid:
                return {"key_known": True}

        return {"key_known": False}

    def _extract_ap_ssid(self, access_point):
        """Extract a readable SSID or host name from an access point object."""
        if access_point is None:
            return None

        if isinstance(access_point, str):
            return None

        try:
            if isinstance(access_point, dict):
                for key in ("hostname", "ssid", "name"):
                    value = access_point.get(key)
                    if value:
                        return str(value)
        except Exception:
            pass

        try:
            if hasattr(access_point, "get"):
                for key in ("hostname", "ssid", "name"):
                    value = access_point.get(key)
                    if value:
                        return str(value)
        except Exception:
            pass

        for attr in ("hostname", "ssid", "name"):
            try:
                value = getattr(access_point, attr, None)
                if value:
                    return str(value)
            except Exception:
                pass

        return None

    def _extract_ap_bssid(self, access_point):
        """Extract and normalize the BSSID from an access point object."""
        if access_point is None:
            return None

        if isinstance(access_point, str):
            return self._normalize_mac(access_point)

        try:
            if isinstance(access_point, dict):
                for key in ("mac", "bssid", "addr", "ap", "ap_mac", "mac_address", "address"):
                    value = access_point.get(key)
                    mac = self._normalize_mac(value)
                    if mac:
                        return mac
        except Exception:
            pass

        try:
            if hasattr(access_point, "get"):
                for key in ("mac", "bssid", "addr", "ap", "ap_mac", "mac_address", "address"):
                    value = access_point.get(key)
                    mac = self._normalize_mac(value)
                    if mac:
                        return mac
        except Exception:
            pass

        for attr in ("mac", "bssid", "addr", "ap", "ap_mac", "mac_address", "address"):
            try:
                value = getattr(access_point, attr, None)
                mac = self._normalize_mac(value)
                if mac:
                    return mac
            except Exception:
                pass

        try:
            return self._extract_mac_from_text(repr(access_point))
        except Exception:
            return None

        return None

    def _extract_ap_channel(self, access_point):
        """Extract the Wi-Fi channel from an access point object."""
        if access_point is None or isinstance(access_point, str):
            return None

        try:
            if isinstance(access_point, dict):
                for key in ("channel", "ch"):
                    value = access_point.get(key)
                    value = self._safe_int(value)
                    if value is not None:
                        return value
        except Exception:
            pass

        try:
            if hasattr(access_point, "get"):
                for key in ("channel", "ch"):
                    value = access_point.get(key)
                    value = self._safe_int(value)
                    if value is not None:
                        return value
        except Exception:
            pass

        for attr in ("channel", "ch"):
            try:
                value = self._safe_int(getattr(access_point, attr, None))
                if value is not None:
                    return value
            except Exception:
                pass

        return None

    def _extract_station_mac(self, client_station):
        """Extract and normalize the station MAC from a client object."""
        if client_station is None:
            return None

        if isinstance(client_station, str):
            return self._normalize_mac(client_station)

        try:
            if isinstance(client_station, dict):
                for key in ("mac", "station", "sta", "client"):
                    value = client_station.get(key)
                    mac = self._normalize_mac(value)
                    if mac:
                        return mac
        except Exception:
            pass

        try:
            if hasattr(client_station, "get"):
                for key in ("mac", "station", "sta", "client"):
                    value = client_station.get(key)
                    mac = self._normalize_mac(value)
                    if mac:
                        return mac
        except Exception:
            pass

        for attr in ("mac", "station", "sta"):
            try:
                value = getattr(client_station, attr, None)
                mac = self._normalize_mac(value)
                if mac:
                    return mac
            except Exception:
                pass

        return None

    # -------------------------------------------------------------------------
    # DATA READERS
    # -------------------------------------------------------------------------

    def _read_ui_values(self, *keys):
        """Read one or more UI values while handling transient UI access failures."""
        results = [None] * len(keys)
        try:
            if self._ui is not None:
                for i, key in enumerate(keys):
                    try:
                        results[i] = self._ui.get(key)
                    except Exception:
                        logging.debug("[pwnagotchlink] ui.get('%s') failed", key, exc_info=True)
        except Exception:
            logging.debug("[pwnagotchlink] ui access failed", exc_info=True)
        return tuple(results)

    def _get_mode(self):
        """Return the current operating mode reported by UI, agent, or flag files."""
        (mode,) = self._read_ui_values("mode")
        if mode:
            return str(mode).strip()

        try:
            if self._agent is not None:
                m = getattr(self._agent, "mode", None)
                if m:
                    return str(m).strip()
        except Exception:
            logging.debug("[pwnagotchlink] agent.mode failed", exc_info=True)

        try:
            if os.path.exists("/root/.pwnagotchi-manual"):
                return "manu"
            if os.path.exists("/root/.pwnagotchi-auto"):
                return "auto"
        except Exception:
            pass

        return None

    def _list_network_interfaces(self, force=False):
        # Serialize the expensive ip/iw reads, without holding the main plugin/SSE lock.
        with self._network_information_lock:
            now = time.monotonic()
            if (not force and self._network_information_cache is not None
                    and now - self._network_information_at < self.NETWORK_INFORMATION_CACHE_SECONDS):
                return copy.deepcopy(self._network_information_cache)
            result = self._read_network_interfaces()
            self._network_information_cache = result
            self._network_information_at = time.monotonic()
            return copy.deepcopy(result)

    def _read_network_interfaces(self):
        """Return the network interfaces exposed by the kernel with light enrichment."""
        modes = self._get_wifi_modes()
        interfaces = []

        for info in self._get_ip_address_info():
            name = info.get("ifname")
            if not name:
                continue

            is_wireless = self._is_wireless_interface(name, modes)
            addr_info = info.get("addr_info") or []
            interfaces.append({
                "name": name,
                "mode": modes.get(name) if is_wireless else None,
                "is_up": "UP" in (info.get("flags") or []),
                "operstate": str(info.get("operstate") or "").lower() or None,
                "mac_address": self._normalize_mac(info.get("address")),
                "ipv4_addresses": [a.get("local") for a in addr_info if a.get("family") == "inet" and a.get("local")],
                "ipv6_addresses": [a.get("local") for a in addr_info if a.get("family") == "inet6" and a.get("local")],
                "mtu": info.get("mtu"),
                "driver": self._get_interface_driver(name),
                "interface_type": self._get_interface_type(name, info, is_wireless),
                "is_wireless": is_wireless,
            })

        interfaces.sort(key=lambda item: item["name"])
        return interfaces

    def _get_ip_address_info(self):
        """Read interface metadata from iproute2 JSON output."""
        try:
            output = subprocess.check_output(
                ["ip", "-d", "-j", "address", "show"],
                stderr=subprocess.DEVNULL,
                timeout=self.SYSTEM_COMMAND_TIMEOUT,
            )
            data = json.loads(output.decode("utf-8", "ignore"))
            return data if isinstance(data, list) else []
        except Exception:
            logging.debug("[pwnagotchlink] ip address show failed", exc_info=True)
            return []

    def _get_wifi_modes(self):
        """Map Wi-Fi interface names to their current iw mode."""
        try:
            output = subprocess.check_output(
                ["iw", "dev"],
                stderr=subprocess.DEVNULL,
                timeout=self.SYSTEM_COMMAND_TIMEOUT,
            )
        except Exception:
            logging.debug("[pwnagotchlink] iw dev failed", exc_info=True)
            return {}

        modes = {}
        current = None
        for line in output.decode("utf-8", "ignore").splitlines():
            stripped = line.strip()
            if stripped.startswith("Interface "):
                current = stripped.split(None, 1)[1].strip()
            elif current and stripped.startswith("type "):
                modes[current] = stripped.split(None, 1)[1].strip()
        return modes

    def _is_wireless_interface(self, name, modes):
        """Return whether the interface looks like a Wi-Fi interface."""
        if name in modes:
            return True
        base = os.path.join("/sys/class/net", name)
        return os.path.exists(os.path.join(base, "wireless")) or os.path.exists(os.path.join(base, "phy80211"))

    def _get_interface_driver(self, name):
        """Return the kernel driver name for the interface when it is available."""
        try:
            path = os.path.realpath(os.path.join("/sys/class/net", name, "device", "driver"))
            driver = os.path.basename(path)
            return driver or None
        except Exception:
            return None

    def _get_interface_type(self, name, info, is_wireless):
        """Classify interfaces into a small stable set for the mobile app."""
        if is_wireless:
            return "wireless"

        link_type = str(info.get("link_type") or "").lower()
        if link_type == "loopback" or name == "lo":
            return "loopback"
        if name.startswith("bnep"):
            return "bluetooth"
        if link_type == "ether":
            return "ethernet"
        return "unknown"

    def _get_channel(self):
        """Return the current Wi-Fi channel from UI or agent state."""
        channel, ch = self._read_ui_values("channel", "ch")
        raw = channel or ch
        if raw is not None:
            val = str(raw).strip()
            if val == "*":
                return None
            try:
                return int(val)
            except ValueError:
                return val

        try:
            if self._agent is not None:
                c = getattr(self._agent, "_current_channel", None)
                if c is not None:
                    return int(c)
        except Exception:
            logging.debug("[pwnagotchlink] agent._current_channel failed", exc_info=True)

        return None

    def _get_aps_on_channel(self):
        """Return the number of access points currently visible on the active channel."""
        (raw,) = self._read_ui_values("aps")
        if raw is not None:
            parsed = self._parse_parenthesized(str(raw))
            if parsed:
                return parsed[0]

        try:
            if self._agent is not None:
                on_ch = getattr(self._agent, "_aps_on_channel", None)
                if on_ch is not None:
                    return int(on_ch)
        except Exception:
            logging.debug("[pwnagotchlink] agent aps_on_channel failed", exc_info=True)

        return None

    def _get_handshakes_total(self):
        """Return the capture count without rescanning an unchanged directory."""
        try:
            handshake_dir = self._get_handshakes_dir()
            fingerprint = self._path_fingerprint(handshake_dir)
            with self._lock:
                if (
                        fingerprint == self._handshake_count_fingerprint
                        and self._handshake_count_cache is not None
                ):
                    return self._handshake_count_cache

            count = len(self._capture_paths(handshake_dir))
            with self._lock:
                self._handshake_count_fingerprint = fingerprint
                self._handshake_count_cache = count
            return count
        except Exception:
            logging.debug("[pwnagotchlink] handshake dir count failed", exc_info=True)

        try:
            (raw,) = self._read_ui_values("pwnd")
            if raw is not None:
                parsed = self._parse_parenthesized(str(raw))
                if parsed and parsed[1] is not None:
                    return parsed[1]
        except Exception:
            logging.debug("[pwnagotchlink] ui pwnd parse failed", exc_info=True)

        return None

    def _get_latest_handshake(self):
        """Return the latest handshake label recorded during this session."""
        with self._lock:
            return self._latest_handshake

    def _get_temperature(self):
        """Return the device temperature as an integer when available."""
        try:
            return int(pwnagotchi.temperature())
        except Exception:
            logging.debug("[pwnagotchlink] temperature read failed", exc_info=True)
            return None

    def _get_cpu_percent(self):
        """Return the CPU load percentage as an integer when available."""
        try:
            return int(pwnagotchi.cpu_load() * 100)
        except Exception:
            logging.debug("[pwnagotchlink] cpu load read failed", exc_info=True)
            return None

    def _get_ram_percent(self):
        """Return the RAM usage percentage as an integer when available."""
        try:
            return int(pwnagotchi.mem_usage() * 100)
        except Exception:
            logging.debug("[pwnagotchlink] ram usage read failed", exc_info=True)
            return None

    def on_bcap_gps_new(self, agent, event):
        """Reuse the GPS events already delivered by the agent's Bettercap stream."""
        report = event.get("data") if isinstance(event, dict) else None
        if isinstance(report, dict):
            with self._gps_lock:
                self._gps_report = dict(report)
                self._gps_received_at = time.monotonic()

    def _get_gps_snapshot(self):
        """Read existing telemetry only; never open or configure GPS hardware."""
        with self._gps_lock:
            report = dict(self._gps_report) if self._gps_report is not None else None
            received_at = self._gps_received_at
        result = self._normalize_live_gps(report or {})
        # A no-fix GPSD report may not carry a usable GPS time. Receipt of a
        # genuine quality-bearing report still proves that the source responds.
        if (report and report.get("FixQuality") and received_at is not None
                and time.monotonic() - received_at <= 15):
            result["detected"] = True
            if result["state"] == "not_detected":
                result["state"] = "no_fix"
        elif report and report.get("FixQuality") and result["state"] == "not_detected":
            result.update(detected=None, state="stale")
        # Reuse the native plugin's successful reader startup before its first
        # satellite report. A configured tty alone is not receiver evidence.
        native = getattr(plugins, "loaded", {}).get("gps")
        device = getattr(native, "options", {}).get("device")
        if (getattr(native, "running", False) and isinstance(device, str)
                and device.startswith("/") and os.path.exists(device)):
            result["detected"] = True
            if result["state"] == "not_detected":
                result["state"] = "no_fix"
        elif report is None and self._agent is None:
            result.update(detected=None, state="unavailable")
        return result

    def _normalize_live_gps(self, data):
        """Separate live receiver evidence, stale measurements and valid fixes."""
        def number(key):
            value = data.get(key)
            return value if (isinstance(value, (int, float)) and not isinstance(value, bool)
                             and math.isfinite(value)) else None

        updated = data.get("Updated")
        timestamp = None
        if isinstance(updated, str):
            try:
                parsed = datetime.fromisoformat(updated.replace("Z", "+00:00"))
                if parsed.tzinfo is not None and parsed.year > 1970:
                    timestamp = parsed.timestamp()
            except (ValueError, OverflowError):
                pass
        age = time.time() - timestamp if timestamp is not None else None
        fresh = age is not None and -5 <= age <= 15
        quality = str(data.get("FixQuality") or "")
        # A configured tty or gps.set coordinates alone do not prove a receiver.
        has_report = timestamp is not None and bool(quality)
        detected = True if fresh and has_report else (None if has_report else False)
        latitude, longitude = number("Latitude"), number("Longitude")
        has_fix = (detected is True and quality in ("1", "2", "3", "4", "5", "6", "7", "8", "Mode2D", "Mode3D")
                   and latitude is not None and -90 <= latitude <= 90
                   and longitude is not None and -180 <= longitude <= 180)
        result = {"detected": detected, "source": "bettercap",
                  "state": "fix" if has_fix else ("no_fix" if detected else
                           ("stale" if has_report else "not_detected")),
                  "updated_at": timestamp, "fix_quality": quality or None}
        # Keep real measurements available as diagnostics, explicitly marked stale
        # or no-fix. Do not expose Bettercap's default zero coordinates as a fix.
        if has_report:
            for source, target in (("NumSatellites", "satellites"), ("HDOP", "hdop")):
                value = number(source)
                if value is not None and value >= 0:
                    result[target] = value
            if has_fix or result["state"] == "stale":
                for source, target in (("Latitude", "latitude"), ("Longitude", "longitude"),
                                       ("Altitude", "altitude"), ("Separation", "separation")):
                    result[target] = number(source)
        return result

    def _start_battery_monitor(self):
        """Battery notifications also work when no Live Activity is running."""
        with self._lock:
            if self._battery_monitor_thread and self._battery_monitor_thread.is_alive():
                return
            self._battery_monitor_stop.clear()

            def monitor():
                while not self._battery_monitor_stop.is_set():
                    try:
                        self._send_battery_update()
                    except Exception:
                        logging.exception("[pwnagotchlink] battery monitor failed")
                    if self._battery_monitor_stop.wait(60):
                        return

            self._battery_monitor_thread = threading.Thread(target=monitor, daemon=True)
            self._battery_monitor_thread.start()

    def _send_battery_update(self):
        """Report changed real levels; the API deduplicates the 20% and 10% alerts."""
        level = self._get_battery_level()
        token = self._get_backend_auth_token()
        if level is None or not token or self._is_local_mode():
            return False
        # A token change is a new association; synchronize its state as well.
        state = (level, token)
        if self._last_backend_battery == state:
            return True
        data, error = self._backend_post_json("/battery", {"battery_level": level}, token=token)
        if error is not None or not isinstance(data, dict) or data.get("ok") is not True:
            return False
        self._last_backend_battery = state
        logging.info("[pwnagotchlink] battery update: level=%s notification_sent=%s live_activity_updated=%s",
                     level, data.get("notification_sent", False), data.get("live_activity_updated", False))
        return True

    def _get_battery_level(self):
        """Return the PiSugar battery level as an integer when available."""
        try:
            self._init_pisugar()
            if self._pisugar is None or getattr(self._pisugar, "ready", True) is False:
                # PiSugarX starts with battery_level=0 before detecting any hardware.
                return None

            level = self._pisugar.battery_level
            if level is None:
                return None

            if isinstance(level, bool) or not isinstance(level, (int, float)) or not math.isfinite(level) or not 0 <= level <= 100:
                return None
            return int(level)
        except Exception:
            logging.debug("[pwnagotchlink] battery level read failed", exc_info=True)
            return None

    def _get_name(self):
        """Return the configured Pwnagotchi name or a hostname fallback."""
        try:
            cfg = getattr(self._agent, "_config", {}) or {} if self._agent else {}
            name = cfg.get("main", {}).get("name")
            if name:
                return name
        except Exception:
            pass
        try:
            return socket.gethostname()
        except Exception:
            return "pwnagotchi"

    def _get_pwnagotchi_version(self):
        return _HOST_VERSION

    def _get_enabled_plugins_count(self):
        """Count enabled plugins from the active main configuration."""
        try:
            cfg = getattr(self._agent, "_config", {}) or {} if self._agent else {}
            plugins_cfg = cfg.get("main", {}).get("plugins", {}) or {}
            count = 0
            for name, plugin_cfg in plugins_cfg.items():
                if name in plugins.database and isinstance(plugin_cfg, dict) and plugin_cfg.get("enabled") is True:
                    count += 1
            return count
        except Exception:
            logging.debug("[pwnagotchlink] enabled plugin count failed", exc_info=True)
            return None

    # Configuration editing is file-based: never mutate the agent's live dictionary.
    # tomlkit preserves comments; all requested changes validate before a single write.
    CONFIG_BACKUP_COUNT = 5
    CONFIG_MAX_BYTES = 1024 * 1024
    CONFIG_MAX_CHANGES = 256

    def _read_config_document(self, cache=False):
        """Cached documents are read-only; writers always request a fresh parse."""
        import tomlkit
        path = self._get_existing_config_path(for_write=not cache)
        if not path or os.path.islink(path):
            raise ValueError("config_file_unavailable")
        metadata = os.stat(path)
        fingerprint = (path, metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)
        cached = getattr(self, "_configuration_read_cache", None)
        if cache and cached is not None and cached[0] == fingerprint:
            return path, cached[1], cached[2]
        with open(path, "rb") as source:
            raw = source.read(self.CONFIG_MAX_BYTES + 1)
        if len(raw) > self.CONFIG_MAX_BYTES:
            raise ValueError("config_file_too_large")
        try:
            document = tomlkit.parse(raw.decode("utf-8"))
        except Exception:
            # A parser error can embed the offending line, including a secret.
            raise ValueError("invalid_config_file") from None
        if cache:
            self._configuration_read_cache = (fingerprint, raw, document)
        return path, raw, document

    @staticmethod
    def _config_revision(raw):
        return hashlib.sha256(raw).hexdigest()

    def _config_path_allowed(self, path):
        if not isinstance(path, list) or not 1 <= len(path) <= 8:
            return False
        if any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", key) for key in path):
            return False
        return path[:2] not in (["main", "plugins"], ["main", "whitelist"])

    # Startup/connectivity risks are declared by full config path. Plugin names
    # and credentials never imply a warning for their whole category.
    CONFIG_SENSITIVE_PATHS = frozenset((
        ("main", "iface"), ("main", "mon_start_cmd"), ("main", "mon_stop_cmd"),
        ("main", "no_restart"), ("main", "confd"), ("main", "custom_plugins"),
        ("main", "custom_plugin_repos"), ("main", "log", "path"), ("main", "log", "path-debug"),
        ("ui", "web", "enabled"), ("ui", "web", "address"), ("ui", "web", "port"),
        ("ui", "web", "auth"), ("ui", "web", "on_frame"),
        ("ui", "display", "enabled"), ("ui", "display", "type"),
        ("bettercap", "scheme"), ("bettercap", "hostname"), ("bettercap", "port"),
        ("bettercap", "handshakes"), ("fs", "memory", "enabled"),
    )) | frozenset(("fs", "memory", "mounts", mount, key)
                  for mount in ("log", "data")
                  for key in ("enabled", "mount", "size", "sync", "zram", "rsync"))
    CONFIG_SECRET_KEYS = frozenset((
        "password", "passwd", "pass", "passphrase", "psk", "secret", "key", "api_key", "apikey",
        "api_token", "token", "access_token", "auth_token", "refresh_token", "client_secret",
        "private_key", "credential", "credentials",
    ))
    CONFIG_SECRET_SUFFIXES = ("_password", "_passwd", "_passphrase", "_psk", "_token", "_secret", "_api_key", "_private_key")
    CONFIG_TRANSPORT = "sealed-v1"
    CONFIG_PAYLOAD_MAX_BYTES = 16 * 1024

    def _config_path_protected(self, path):
        return path == ["main", "confd"]

    def _config_path_sensitive(self, path):
        return tuple(path) in self.CONFIG_SENSITIVE_PATHS

    def _config_path_secret(self, path):
        # Only the leaf is a credential. E.g. display_password.enabled is a bool,
        # not a secret, and display_password must not taint its children.
        return bool(path) and self._is_secret_config_key(path[-1])

    def _configuration_sealing_available(self):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from flask_wtf.csrf import generate_csrf
            return True
        except ImportError:
            return False

    def _config_entry(self, path, value, secure=False):
        import math
        kind = self._plugin_config_value_type(value)
        values = value if isinstance(value, list) else [value]
        if any(isinstance(item, float) and not math.isfinite(item) for item in values):
            kind = "unsupported"
        if path == ["personality", "channels"] and isinstance(value, list):
            kind = "number_array"
        secret = self._config_path_secret(path) and not isinstance(value, bool)
        return {
            "key": path[-1], "type": kind,
            "value": "••••••" if secret else (
                "Unsupported value" if kind == "unsupported" else value
            ),
            "editable": (kind != "unsupported" and self._config_path_allowed(path)
                         and not self._config_path_protected(path)
                         and (not secret or (secure and kind == "string"))),
            "sensitive": self._config_path_sensitive(path), "secret": secret,
        }

    def _handle_mutation_transport(self, request):
        if self._request_method(request) != "GET":
            return self._config_json_response({"ok": False, "error": "method_not_allowed"}), 405
        try:
            from flask_wtf.csrf import generate_csrf
        except ImportError:
            return self._config_json_response({"ok": False, "error": "secure_transport_unavailable"}), 503
        # A CSRF token authorizes no action: pairing still requires its physical
        # opt-in; every other mutation still requires HMAC (or the clock challenge).
        return self._config_json_response({"ok": True, "transport": self.CONFIG_TRANSPORT if self._configuration_sealing_available() else "",
                                           "csrf_token": generate_csrf()}), 200

    def _mutation_request_error(self, request):
        """Validate POST, CSRF/session and JSON after the route's authentication check."""
        if self._request_method(request) != "POST":
            return self._config_json_response({"ok": False, "error": "method_not_allowed"}), 405
        try:
            from flask_wtf.csrf import validate_csrf
            validate_csrf(request.headers.get("X-CSRFToken"))
        except ImportError:
            return self._config_json_response({"ok": False, "error": "secure_transport_unavailable"}), 503
        except Exception:
            return self._config_json_response({"ok": False, "error": "invalid_csrf_token"}), 400
        if not request.is_json or not isinstance(request.get_json(silent=True), dict):
            return self._config_json_response({"ok": False, "error": "invalid_json_payload"}), 400
        return None

    def _open_configuration_payload(self, request, plugin_name):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        if request.content_length is None or request.content_length > 24 * 1024:
            raise ValueError("payload_too_large")
        envelope = request.get_json(silent=True)
        if not isinstance(envelope, dict) or envelope.get("transport") != self.CONFIG_TRANSPORT:
            raise ValueError("invalid_encrypted_payload")
        try:
            combined = base64.b64decode(envelope["sealed"], validate=True)
            if not 28 <= len(combined) <= self.CONFIG_PAYLOAD_MAX_BYTES + 28:
                raise ValueError("invalid_encrypted_payload")
            token = self._get_registered_auth_token()
            key = HKDF(algorithm=hashes.SHA256(), length=32,
                       salt=b"PwnagotchLink/config/sealed-v1", info=b"configuration-save").derive(token.encode("utf-8"))
            aad = ("POST\n" + request.path + "\n" + (plugin_name or "")).encode("utf-8")
            raw = AESGCM(key).decrypt(combined[:12], combined[12:], aad)
            return json.loads(raw)
        except Exception:
            # Never include ciphertext, supplied values or crypto errors in logs.
            raise ValueError("invalid_encrypted_payload") from None

    def _plugin_config_table(self, document, name, create=False):
        import tomlkit
        configured = document.get("main", {}).get("plugins", {})
        if name not in configured and name not in plugins.database and name not in plugins.loaded:
            raise ValueError("plugin_not_found")
        if create:
            return document.setdefault("main", tomlkit.table()).setdefault("plugins", tomlkit.table()).setdefault(name, tomlkit.table())
        return configured.get(name, {})

    def _plugin_configuration_keys(self, table, prefix=()):
        keys = []
        for key, value in table.items():
            path = prefix + (str(key),)
            keys.append(".".join(path))
            if isinstance(value, dict):
                keys.extend(self._plugin_configuration_keys(value, path))
        return keys

    def _plugin_payload(self, name, table, configured=True, include_keys=True):
        payload = {
            "name": str(name), "enabled": bool(table.get("enabled", False)),
            "loaded": name in plugins.loaded and plugins.loaded.get(name) is not None,
            "installed": name in plugins.database, "configured": configured,
            "can_toggle": name != "pwnagotchlink" and name in plugins.database,
            "parameter_count": sum(not isinstance(value, dict) for value in table.values()),
            "category_count": sum(isinstance(value, dict) for value in table.values()),
        }

        if include_keys:
            payload["configuration_keys"] = self._plugin_configuration_keys(table)
        return payload

    def _config_items(self, table, path, plugin_name=None):
        return [(str(key), value) for key, value in table.items()
                if plugin_name is not None or path + [str(key)] not in (["main", "plugins"], ["main", "whitelist"])]

    def _config_category(self, table, path, plugin_name=None):
        items = self._config_items(table, path, plugin_name)
        return {"path": path, "parameter_count": sum(not isinstance(value, dict) for _, value in items),
                "category_count": sum(isinstance(value, dict) for _, value in items)}

    def _configuration_policy(self, secure=False):
        return {"sensitive_paths": sorted(self.CONFIG_SENSITIVE_PATHS),
                "secret_keys": sorted(self.CONFIG_SECRET_KEYS),
                "secret_suffixes": self.CONFIG_SECRET_SUFFIXES, "secure_transport": secure}

    def _configuration_index(self, document, raw, query="", secure=False):
        revision = self._config_revision(raw)
        key = (revision, tuple(sorted(plugins.database)),
               tuple(sorted((str(name), value is not None) for name, value in plugins.loaded.items())))
        if self._configuration_catalogue is None or self._configuration_catalogue[0] != key:
            root = document.unwrap()
            categories = []
            def visit(table, path):
                items = self._config_items(table, path)
                if path or any(not isinstance(value, dict) for _, value in items):
                    categories.append((self._config_category(table, path),
                                       [".".join(path).casefold()] + [name.casefold() for name, _ in items]))
                for name, value in items:
                    if isinstance(value, dict):
                        visit(value, path + [name])
            visit(root, [])
            configured = root.get("main", {}).get("plugins", {})
            plugin_items = []
            for name in sorted(set(configured) | set(plugins.database) | set(plugins.loaded)):
                table = configured.get(name, {})
                plugin_items.append((self._plugin_payload(name, table, name in configured, include_keys=False),
                                     [("main.plugins." + name).casefold()] +
                                     [value.casefold() for value in self._plugin_configuration_keys(table)]))
            # Metadata and key names only: never cache/return configuration values or secrets here.
            self._configuration_catalogue = (key, categories, plugin_items)
        _, categories, plugin_items = self._configuration_catalogue
        query = query.strip().casefold()
        selected_categories = [value for value, terms in categories
                               if (any(query in term for term in terms) if query else len(value["path"]) <= 1)]
        selected_plugins = [value for value, terms in plugin_items if not query or any(query in term for term in terms)]
        return copy.deepcopy({"ok": True, "revision": revision, "categories": selected_categories,
                              "plugins": selected_plugins, "policy": self._configuration_policy(secure)})

    def _handle_configuration_index(self, request):
        if self._request_method(request) != "GET":
            return self._config_json_response({"ok": False, "error": "method_not_allowed"}), 405
        query = str(self._request_arg(request, "search") or "")
        if len(query) > 256:
            return self._config_json_response({"ok": False, "error": "invalid_search"}), 400
        try:
            with self._lock:
                _, raw, document = self._read_config_document(cache=True)
                secure = (request.headers.get("X-PwnagotchLink-Config-Transport") == self.CONFIG_TRANSPORT
                          and self._configuration_sealing_available())
                return self._config_json_response(self._configuration_index(document, raw, query, secure)), 200
        except Exception:
            logging.exception("[pwnagotchlink] configuration index failed")
            return self._config_json_response({"ok": False, "error": "config_read_failed"}), 500

    @staticmethod
    def _configuration_scope(value):
        if not isinstance(value, list) or len(value) > 8 or any(
            not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", key) for key in value
        ):
            raise ValueError("invalid_config_path")
        return value

    def _config_snapshot(self, document, raw, plugin_name=None, scope=None, extra_paths=(), secure=False):
        sections = []
        if plugin_name is None:
            root = document.unwrap()
        else:
            table = self._plugin_config_table(document, plugin_name)
            root = table.unwrap() if hasattr(table, "unwrap") else dict(table)
            root.setdefault("enabled", False)
        prefix = [] if plugin_name is None else ["main", "plugins", plugin_name]
        def visit(table, path):
            entries, children = [], []
            for key, value in table.items():
                child = path + [str(key)]
                if plugin_name is None and child in (["main", "plugins"], ["main", "whitelist"]):
                    continue
                if isinstance(value, dict):
                    children.append((value, child))
                else:
                    entry = self._config_entry(prefix + child, value, secure=secure)
                    if plugin_name is not None:
                        entry["editable"] = (entry["type"] != "unsupported" and len(child) <= 8
                                             and all(re.fullmatch(r"[A-Za-z0-9_-]{1,80}", part) for part in child)
                                             and not self._config_path_protected(prefix + child)
                                             and (not entry["secret"] or (secure and entry["type"] == "string")))
                        if child == ["enabled"]:
                            entry["editable"] = self._plugin_payload(plugin_name, root)["can_toggle"]
                    entries.append(entry)
            if entries or (path and not children):
                sections.append({"path": path, "entries": entries})
            for value, child in children:
                visit(value, child)
        categories = []
        if plugin_name is None and scope == ["main", "whitelist"]:
            # The whitelist is a leaf edited by its dedicated sheet. Never expose
            # its siblings, or include it in the general browser/search results.
            entry = self._config_entry(scope, self._configuration_whitelist(document), secure=secure)
            entry.update(type="string_array", editable=True)
            sections.append({"path": ["main"], "entries": [entry]})
        elif scope is None:
            visit(root, [])
        else:
            paths, seen = [], set()
            for path in [scope] + list(extra_paths):
                if tuple(path) not in seen:
                    seen.add(tuple(path))
                    paths.append(path)
            for path in paths:
                self._configuration_scope(path)
                if plugin_name is None and path and not self._config_path_allowed(path):
                    raise ValueError("protected_config_path")
                table = root
                for part in path:
                    table = table.get(part) if isinstance(table, dict) else None
                if not isinstance(table, dict):
                    raise ValueError("section_not_found")
                # Only direct values are exposed; child tables are metadata until opened.
                direct = {key: value for key, value in self._config_items(table, path, plugin_name)
                          if not isinstance(value, dict)}
                before = len(sections)
                visit(direct, path)
                if len(sections) == before:
                    sections.append({"path": path, "entries": []})
                for key, value in self._config_items(table, path, plugin_name):
                    if isinstance(value, dict):
                        categories.append(self._config_category(value, path + [key], plugin_name))
        snapshot = {"ok": True, "revision": self._config_revision(raw), "sections": sections,
                    "policy": self._configuration_policy(secure)}
        if scope is not None:
            snapshot.update(scope=scope, categories=categories)
        if plugin_name is not None:
            snapshot["plugin"] = self._plugin_payload(plugin_name, root, include_keys=scope is None)
        return snapshot

    def _config_json_response(self, payload):
        response = self._json_response(payload)
        response.headers["Cache-Control"] = "no-store"
        return response

    def _handle_get_configuration(self, request, plugin_name=None, paged=False):
        if self._request_method(request) != "GET":
            return self._config_json_response({"ok": False, "error": "method_not_allowed"}), 405
        try:
            with self._lock:
                _, raw, document = self._read_config_document(cache=True)
                scope = self._configuration_scope(json.loads(self._request_arg(request, "path") or "[]")) if paged else None
                secure = (request.headers.get("X-PwnagotchLink-Config-Transport") == self.CONFIG_TRANSPORT
                          and self._configuration_sealing_available())
                return self._config_json_response(self._config_snapshot(
                    document, raw, plugin_name=plugin_name, scope=scope, secure=secure)), 200
        except ValueError as error:
            if paged or str(error) == "plugin_not_found":
                code = str(error) if re.fullmatch(r"[a-z_]+", str(error)) else "invalid_config_path"
                status = 404 if code in ("plugin_not_found", "section_not_found") else 400
                return self._config_json_response({"ok": False, "error": code}), status
            logging.exception("[pwnagotchlink] configuration read failed")
            return self._config_json_response({"ok": False, "error": "config_read_failed"}), 500
        except Exception:
            logging.exception("[pwnagotchlink] configuration read failed")
            return self._config_json_response({"ok": False, "error": "config_read_failed"}), 500

    def _validate_configuration_value(self, path, value, previous):
        import math
        if self._plugin_config_value_type(value) == "unsupported":
            raise ValueError("unsupported_value_type")
        if previous is not None:
            # bool is an int subclass in Python; require exact primitive types.
            if type(value) is not type(previous):
                raise ValueError("existing_value_type_cannot_change")
            if isinstance(value, list) and previous:
                # TOML permits mixed integer/float arrays. iOS edits both as a
                # number array, so compare the array kind, not its first element.
                if value and self._plugin_config_value_type(value) != self._plugin_config_value_type(previous):
                    raise ValueError("existing_array_type_cannot_change")
        values = value if isinstance(value, list) else [value]
        if any(isinstance(item, float) and not math.isfinite(item) for item in values):
            raise ValueError("non_finite_number")
        if len(json.dumps(value, ensure_ascii=False).encode("utf-8")) > 16384:
            raise ValueError("value_too_large")
        if path == ["main", "whitelist"]:
            if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
                raise ValueError("invalid_whitelist")
            if len(set(value)) != len(value):
                raise ValueError("duplicate_whitelist_entry")
        if path == ["main", "name"] and (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", value)):
            raise ValueError("invalid_hostname")
        if path == ["main", "lang"] and (not isinstance(value, str) or not re.fullmatch(r"[a-z]{2}(?:[_-][A-Za-z]{2})?", value)):
            raise ValueError("invalid_language")
        if path == ["personality", "channels"]:
            if not isinstance(value, list) or any(type(item) is not int or not 1 <= item <= 196 for item in value):
                raise ValueError("invalid_channels")
        if path == ["personality", "min_rssi"] and not -127 <= value <= 0:
            raise ValueError("invalid_rssi")
        if path[0] == "personality" and isinstance(value, (int, float)) and path[-1] != "min_rssi" and value < 0:
            raise ValueError("negative_personality_value")
        if path == ["ui", "fps"] and not 0 < value <= 60:
            raise ValueError("invalid_fps")
        if path == ["ui", "display", "rotation"] and value not in (0, 90, 180, 270):
            raise ValueError("invalid_rotation")
        if path in (["ui", "web", "port"], ["bettercap", "port"]):
            if type(value) is not int or not 1 <= value <= 65535:
                raise ValueError("invalid_port")

    def _apply_configuration_changes(self, document, changes, plugin_name=None, secure=False, whitelist_scope=False):
        import tomlkit
        seen = set()
        if plugin_name is not None:
            self._plugin_config_table(document, plugin_name, create=True)
        for change in changes:
            if not isinstance(change, dict):
                raise ValueError("invalid_change")
            path = change.get("path")
            if plugin_name is not None:
                if change.get("operation") == "section":
                    raise ValueError("plugin_sections_read_only")
                if not isinstance(path, list) or not path or len(path) > 8 or any(
                    not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", key) for key in path
                ):
                    raise ValueError("invalid_config_path")
                relative = path
                path = ["main", "plugins", plugin_name] + relative
                if relative == ["enabled"]:
                    if not self._plugin_payload(plugin_name, {})["can_toggle"] or change.get("operation") != "set" or change.get("type") != "boolean":
                        raise ValueError("protected_config_path")
                elif relative[0] == "enabled":
                    raise ValueError("protected_config_path")
            elif whitelist_scope and path == ["main", "whitelist"]:
                if change.get("operation") != "set" or change.get("type") != "string_array":
                    raise ValueError("protected_config_path")
            elif not self._config_path_allowed(path):
                raise ValueError("protected_config_path")
            if self._config_path_protected(path):
                raise ValueError("protected_config_path")
            if self._config_path_secret(path) and not secure and change.get("type") != "boolean":
                raise ValueError("secure_transport_required")
            if self._config_path_secret(path) and change.get("operation") == "set" and change.get("type") not in ("string", "boolean"):
                raise ValueError("unsupported_secret_type")
            identity = tuple(path)
            if identity in seen:
                raise ValueError("duplicate_config_path")
            seen.add(identity)
            table = document
            for segment in path[:-1]:
                if segment not in table or not isinstance(table[segment], dict):
                    raise ValueError("section_not_found")
                table = table[segment]
            key = path[-1]
            operation = change.get("operation")
            if operation == "section":
                if key in table:
                    raise ValueError("section_already_exists")
                table.add(key, tomlkit.table())
            elif operation == "set":
                if key in table and isinstance(table[key], dict):
                    raise ValueError("cannot_replace_section")
                if change.get("value") is None:
                    raise ValueError("invalid_change")
                value = self._parse_plugin_config_value(change["value"], change.get("type"))
                previous = table.unwrap().get(key) if hasattr(table, "unwrap") else table.get(key)
                self._validate_configuration_value(path, value, previous)
                if not self._same_config_value(value, previous):
                    table[key] = value
            elif operation == "delete":
                if self._config_path_sensitive(path):
                    raise ValueError("sensitive_config_deletion")
                if key not in table or isinstance(table[key], dict):
                    raise ValueError("config_key_not_found")
                if self._plugin_config_value_type(table[key]) == "unsupported":
                    raise ValueError("unsupported_value_type")
                del table[key]
            else:
                raise ValueError("unsupported_operation")

    @staticmethod
    def _same_config_value(left, right):
        # Python considers True, 1 and 1.0 equal. TOML treats them as different types.
        if type(left) is not type(right):
            return False
        same = PwnagotchLink._same_config_value
        if isinstance(left, dict):
            return left.keys() == right.keys() and all(same(left[k], right[k]) for k in left)
        if isinstance(left, list):
            return len(left) == len(right) and all(same(a, b) for a, b in zip(left, right))
        if isinstance(left, float):
            return left.hex() == right.hex()
        if hasattr(left, "isoformat"):
            return left.isoformat() == right.isoformat()
        return left == right

    def _verify_config_changes(self, original, updated, changes, plugin_name):
        """Replay the validated intent on plain values, independently of tomlkit's editor."""
        expected = tomlkit.parse(original.decode("utf-8")).unwrap()
        root = expected
        if plugin_name is not None:
            for segment in ("main", "plugins", plugin_name):
                root = root.setdefault(segment, {})
        for change in changes:
            table = root
            for segment in change["path"][:-1]:
                table = table[segment]
            key = change["path"][-1]
            operation = change["operation"]
            if operation == "delete":
                del table[key]
            elif operation == "section":
                table[key] = {}
            elif operation == "set":
                table[key] = self._parse_plugin_config_value(change["value"], change["type"])
            else:
                raise ValueError("unsupported_operation")
        actual = tomlkit.parse(updated.decode("utf-8")).unwrap()
        if not self._same_config_value(expected, actual):
            raise ValueError("unexpected_config_change")

    def _rotate_config_backups(self, backup):
        # Keep .bak compatible with earlier versions, then .bak.1 through .bak.4.
        for index in range(self.CONFIG_BACKUP_COUNT - 1, 0, -1):
            previous = backup if index == 1 else backup + "." + str(index - 1)
            if not os.path.lexists(previous):
                continue
            info = os.lstat(previous)
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError("unsafe_config_backup")
            os.replace(previous, backup + "." + str(index))

    def _write_config_document(self, path, original, document, changes, plugin_name):
        if path != self._get_existing_config_path(for_write=True):
            raise ValueError("config_file_unavailable")
        updated = tomlkit.dumps(document).encode("utf-8")
        if len(updated) > self.CONFIG_MAX_BYTES:
            raise ValueError("config_file_too_large")
        self._verify_config_changes(original, updated, changes, plugin_name)
        directory = os.path.dirname(path)
        # Lock the directory rather than the live inode: a rename changes that inode.
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        pending = []
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("config_conflict") from None
            metadata = os.lstat(path)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError("config_file_unavailable")

            def check_original():
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
                    current = os.fstat(source.fileno())
                    if (not os.path.samestat(metadata, current)
                            or current.st_ctime_ns != metadata.st_ctime_ns
                            or source.read(self.CONFIG_MAX_BYTES + 1) != original):
                        raise ValueError("config_conflict")
                if not os.path.samestat(metadata, os.lstat(path)):
                    raise ValueError("config_conflict")

            def stage(data, mode):
                descriptor, temporary = tempfile.mkstemp(prefix=".pwnagotchlink-config-", dir=directory)
                pending.append(temporary)
                with os.fdopen(descriptor, "wb") as output:
                    os.fchown(output.fileno(), metadata.st_uid, metadata.st_gid)
                    os.fchmod(output.fileno(), mode)
                    output.write(data)
                    output.flush()
                    os.fsync(output.fileno())
                return temporary

            check_original()
            if updated == original:
                return original
            replacement = stage(updated, metadata.st_mode & 0o777)
            backup = path + ".pwnagotchlink.bak"
            saved = stage(original, 0o600)
            check_original()
            self._rotate_config_backups(backup)
            os.replace(saved, backup)
            os.fsync(lock)
            check_original()
            os.replace(replacement, path)
            try:
                os.fsync(lock)
            except OSError:
                # The replacement has already committed. Do not invite a second write.
                logging.exception("[pwnagotchlink] config directory sync failed after replacement")
            return updated
        finally:
            os.close(lock)
            for temporary in pending:
                try:
                    os.unlink(temporary)
                except FileNotFoundError:
                    pass

    def _handle_save_configuration(self, request, plugin_name=None):
        if not self._configuration_sealing_available():
            return self._config_json_response({"ok": False, "error": "secure_transport_unavailable"}), 503
        try:
            payload = self._open_configuration_payload(request, plugin_name)
        except Exception:
            return self._config_json_response({"ok": False, "error": "invalid_encrypted_payload"}), 400
        try:
            snapshot = self._commit_configuration_changes(payload, plugin_name=plugin_name, secure=True)
            return self._config_json_response(snapshot), 200
        except (ValueError, TypeError, OverflowError, FileNotFoundError) as error:
            return self._configuration_save_error(error)
        except Exception:
            logging.exception("[pwnagotchlink] configuration save failed")
            return self._config_json_response({"ok": False, "error": "config_save_failed"}), 500

    def _configuration_save_error(self, error):
        reason = str(error)
        if reason == "config_conflict":
            return self._config_json_response({"ok": False, "error": reason}), 409
        if isinstance(error, FileNotFoundError):
            reason = "config_file_not_found"
        # Validation errors contain static codes, never supplied values.
        code = reason if re.fullmatch(r"[a-z_]+", reason) else "invalid_value"
        direct = ("invalid_payload", "invalid_change_count", "sensitive_confirmation_required")
        return self._config_json_response({"ok": False, "error": code if code in direct else "config_validation_failed",
                                           "message": code}), 400

    def _commit_configuration_changes(self, payload, plugin_name=None, secure=False):
        """One revision-checked, validated, atomic transaction for every editor."""
        if not isinstance(payload, dict) or not isinstance(payload.get("changes"), list):
            raise ValueError("invalid_payload")
        changes = payload["changes"]
        if not 1 <= len(changes) <= self.CONFIG_MAX_CHANGES:
            raise ValueError("invalid_change_count")
        with self._lock:
            path, raw, document = self._read_config_document()
            if payload.get("revision") != self._config_revision(raw):
                raise ValueError("config_conflict")
            prefix = [] if plugin_name is None else ["main", "plugins", plugin_name]
            sensitive = sorted(".".join(prefix + change["path"]) for change in changes
                               if isinstance(change, dict) and isinstance(change.get("path"), list)
                               and change["path"] and all(isinstance(key, str) for key in change["path"])
                               and self._config_path_sensitive(prefix + change["path"]))
            # Older clients sent a blanket true even when no review was displayed.
            if sensitive and (payload.get("acknowledge_sensitive") is not True
                              or payload.get("confirmed_sensitive_paths") != sensitive):
                raise ValueError("sensitive_confirmation_required")
            scope = self._configuration_scope(payload["scope"]) if "scope" in payload else None
            if scope is not None:
                for change in changes:
                    if not isinstance(change, dict):
                        raise ValueError("invalid_change")
                    change_path = self._configuration_scope(change.get("path"))
                    if change_path[:len(scope)] != scope and not (
                        change.get("operation") == "section" and scope[:len(change_path)] == change_path
                    ):
                        raise ValueError("change_outside_scope")
            whitelist_scope = plugin_name is None and scope == ["main", "whitelist"]
            self._apply_configuration_changes(document, changes, plugin_name=plugin_name, secure=secure,
                                              whitelist_scope=whitelist_scope)
            # Prepare the response before writing; whitelist responses expose only that leaf.
            extra_paths = [] if whitelist_scope else [
                change["path"] if change["operation"] == "section" else change["path"][:-1] for change in changes]
            snapshot = self._config_snapshot(document, raw, plugin_name=plugin_name, scope=scope,
                                             extra_paths=extra_paths, secure=secure)
            updated = self._write_config_document(path, raw, document, changes, plugin_name)
            snapshot.update(revision=self._config_revision(updated), requires_restart=True)
            return snapshot

    def _handle_get_plugins(self, request):
        """Return every discovered plugin and its configured/runtime state."""
        if self._request_method(request) != "GET":
            return self._json_response({
                "ok": False,
                "error": "method_not_allowed",
            }), 405

        try:
            config = self._active_pwnagotchi_config()
            configured_plugins = config.get("main", {}).get("plugins", {}) or {}
            discovered_names = set(plugins.database.keys())
            discovered_names.update(configured_plugins.keys())
            discovered_names.update(plugins.loaded.keys())

            plugin_items = []
            for name in sorted(discovered_names, key=lambda value: str(value).lower()):
                plugin_config = configured_plugins.get(name, {}) or {}
                plugin_items.append(self._plugin_payload(name, plugin_config, name in configured_plugins))

            return self._config_json_response({
                "ok": True,
                "plugins": plugin_items,
            }), 200
        except Exception:
            logging.exception("[pwnagotchlink] get plugins handler error")
            return self._json_response({
                "ok": False,
                "error": "plugins_list_failed",
            }), 500

    def _handle_get_plugin_config(self, request):
        """Return a plugin configuration as ordered, typed key/value entries."""
        if self._request_method(request) != "GET":
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405

        name = str(self._request_arg(request, "plugin") or "").strip()
        if not re.match(r"^[A-Za-z0-9_-]+$", name):
            return self._json_response({"ok": False, "error": "invalid_plugin_name"}), 400

        config = self._active_pwnagotchi_config()
        configured_plugins = config.get("main", {}).get("plugins", {}) or {}
        if name not in plugins.database and name not in configured_plugins and name not in plugins.loaded:
            return self._json_response({"ok": False, "error": "plugin_not_found"}), 404

        plugin_config = configured_plugins.get(name, {}) or {}
        entries = [self._config_entry(["main", "plugins", name, str(key)], value)
                   for key, value in plugin_config.items() if key != "enabled"]
        # Legacy readers use the same masking/type policy, with relative keys.
        for entry in entries:
            entry["editable"] = entry["type"] != "unsupported" and not entry["secret"]
        return self._config_json_response({
            "ok": True,
            "plugin": name,
            "entries": entries,
        }), 200

    def _handle_toggle_plugin(self, request):
        return self._handle_plugin_config_mutation(request, "toggle")

    def _handle_set_plugin_config(self, request):
        return self._handle_plugin_config_mutation(request, "set")

    def _handle_add_plugin_config(self, request):
        return self._handle_plugin_config_mutation(request, "add")

    def _handle_delete_plugin_config(self, request):
        return self._handle_plugin_config_mutation(request, "delete")

    def _handle_plugin_config_mutation(self, request, operation):
        """Share file-preserving writes with the general editor, without changing live state."""
        if self._request_method(request) != "POST":
            return self._json_response({"ok": False, "error": "method_not_allowed"}), 405
        payload = self._request_json(request)
        name = str(payload.get("plugin") or "").strip()
        key = "enabled" if operation == "toggle" else str(payload.get("key") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            return self._json_response({"ok": False, "error": "invalid_config_key"}), 400
        if self._is_secret_config_key(key) or (key == "enabled" and operation != "toggle"):
            return self._json_response({"ok": False, "error": "protected_config_key"}), 400
        if name == "pwnagotchlink" and operation == "toggle":
            return self._json_response({"ok": False, "error": "cannot_toggle_pwnagotchlink"}), 409
        try:
            with self._lock:
                _, raw, document = self._read_config_document()
                table = self._plugin_config_table(document, name)
                if operation in ("set", "delete") and key not in table:
                    return self._json_response({"ok": False, "error": "config_key_not_found"}), 404
                if operation == "add" and key in table:
                    return self._json_response({"ok": False, "error": "config_key_already_exists"}), 409
                if operation == "delete":
                    updated = True
                    value = None
                    change = {"operation": "delete", "path": [key]}
                else:
                    kind = "boolean" if operation == "toggle" else payload.get("type")
                    value = self._parse_plugin_config_value(
                        payload.get("enabled" if operation == "toggle" else "value"), kind
                    )
                    updated = key not in table or table[key] != value
                    change = {"operation": "set", "path": [key], "type": kind,
                              "value": payload.get("enabled" if operation == "toggle" else "value")}
                self._commit_configuration_changes({"revision": self._config_revision(raw), "changes": [change],
                                                    "scope": []}, plugin_name=name)
                response = {"ok": True, "updated": updated, "plugin": name, "requires_restart": updated}
                if operation == "toggle":
                    response.update(enabled=value, loaded=name in plugins.loaded and plugins.loaded[name] is not None)
                return self._config_json_response(response), 200
        except (ValueError, TypeError, OverflowError) as error:
            if str(error) == "plugin_not_found":
                return self._config_json_response({"ok": False, "error": "plugin_not_found"}), 404
            return self._json_response({"ok": False, "error": "invalid_config_value"}), 400
        except Exception:
            logging.exception("[pwnagotchlink] plugin config mutation failed")
            return self._json_response({"ok": False, "error": "plugin_config_update_failed"}), 500

    def _plugin_config_value_type(self, value):
        if hasattr(value, "unwrap"):
            value = value.unwrap()
        if isinstance(value, bool):
            return "boolean"
        if isinstance(value, int):
            return "integer" if -(2 ** 63) <= value < 2 ** 63 else "unsupported"
        if isinstance(value, float):
            return "float"
        if isinstance(value, str):
            return "string"
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return "string_array"
        # Number arrays are represented as Double on iOS. Protect large integer
        # values from a lossy round trip through that representation.
        if isinstance(value, list) and all(
                isinstance(item, float) or (type(item) is int and abs(item) <= 2 ** 53) for item in value):
            return "number_array"
        return "unsupported"

    def _parse_plugin_config_value(self, raw_value, value_type):
        raw = "" if raw_value is None else str(raw_value)
        if value_type == "string":
            return raw
        if value_type == "boolean":
            normalized = raw.strip().lower()
            if normalized not in ("true", "false", "1", "0", "yes", "no", "on", "off"):
                raise ValueError("invalid boolean")
            return normalized in ("true", "1", "yes", "on")
        if value_type == "integer":
            return int(raw)
        if value_type == "float":
            return float(raw)
        if value_type in ("string_array", "number_array"):
            value = json.loads(raw)
            if not isinstance(value, list):
                raise ValueError("array value expected")
            if value_type == "string_array" and not all(isinstance(item, str) for item in value):
                raise ValueError("string array expected")
            if value_type == "number_array" and not all(
                isinstance(item, (int, float)) and not isinstance(item, bool) for item in value
            ):
                raise ValueError("number array expected")
            return value
        raise ValueError("unsupported config value type")

    def _is_secret_config_key(self, key):
        # Credential masking policy, distinct from startup-risk warnings.
        normalized = str(key or "").lower().replace("-", "_")
        return normalized in self.CONFIG_SECRET_KEYS or normalized.endswith(self.CONFIG_SECRET_SUFFIXES)

    def _active_pwnagotchi_config(self):
        """Read saved values so pending edits survive edits through either UI."""
        _, _, document = self._read_config_document(cache=True)
        return document.unwrap()

    def _init_pisugar(self):
        """Reuse PiSugarX's reader, including after late loading or disabling."""
        native = getattr(plugins, "loaded", {}).get("pisugarx")
        self._pisugar = getattr(native, "ps", None)

    def _battery_plugged(self, level):
        """Use the same external power signal as PiSugarX's CHG label."""
        if level is None:
            return None
        try:
            reader = self._pisugar
            getter = getattr(reader, "get_battery_power_plugged", None)
            value = getter() if callable(getter) else getattr(reader, "battery_charging", None)
            if isinstance(value, (bool, int)) and value in (0, 1):
                return bool(value)
        except Exception:
            logging.debug("[pwnagotchlink] PiSugar power detection failed", exc_info=True)
        return None

    def _get_power_supply_type(self):
        """Keep the original status values for older clients."""
        level = self._get_battery_level()
        if level is not None:
            return "battery_charging" if self._battery_plugged(level) else "battery"

        try:
            base = "/sys/class/power_supply"
            if os.path.isdir(base):
                mains_online = False
                battery_present = False
                battery_charging = False

                for entry in os.listdir(base):
                    p = os.path.join(base, entry)
                    type_path = os.path.join(p, "type")
                    online_path = os.path.join(p, "online")
                    status_path = os.path.join(p, "status")

                    ps_type = None
                    if os.path.exists(type_path):
                        try:
                            with open(type_path, "r") as f:
                                ps_type = f.read().strip().lower()
                        except Exception:
                            ps_type = None

                    if ps_type == "mains" and os.path.exists(online_path):
                        try:
                            with open(online_path, "r") as f:
                                mains_online = f.read().strip() == "1"
                        except Exception:
                            pass

                    if ps_type == "battery":
                        battery_present = True
                        if os.path.exists(status_path):
                            try:
                                with open(status_path, "r") as f:
                                    status = f.read().strip().lower()
                                if status == "charging":
                                    battery_charging = True
                            except Exception:
                                pass

                if battery_present and battery_charging:
                    return "battery_charging"
                if battery_present and mains_online:
                    return "usb"
                if battery_present:
                    return "battery"
                if mains_online:
                    return "usb"
        except Exception:
            logging.debug("[pwnagotchlink] power_supply sysfs detection failed", exc_info=True)

        try:
            if os.path.exists("/sys/class/power_supply"):
                return "usb"
        except Exception:
            pass

        return "usb"

    def _cached_internet_access(self):
        """A local health check never waits for DNS or an outbound connection."""
        with self._internet_lock:
            connected = self._internet_result is True
            if (self._internet_probe_running
                    or (self._internet_result is not None
                        and time.monotonic() - self._internet_checked_at < self.INTERNET_PROBE_INTERVAL)
                    or self._handshake_shutdown.is_set()):
                return connected
            self._internet_probe_running = True

        def probe():
            try:
                result = bool(self._has_internet_access())
                with self._internet_lock:
                    if not self._handshake_shutdown.is_set():
                        self._internet_result = result
                        self._internet_checked_at = time.monotonic()
            except Exception:
                logging.debug("[pwnagotchlink] connectivity probe failed", exc_info=True)
                with self._internet_lock:
                    if not self._handshake_shutdown.is_set():
                        self._internet_checked_at = time.monotonic()
                        self._internet_result = False
            finally:
                with self._internet_lock:
                    self._internet_probe_running = False

        try:
            threading.Thread(target=probe, name="InternetProbe", daemon=True).start()
        except Exception:
            with self._internet_lock:
                self._internet_probe_running = False
            logging.exception("[pwnagotchlink] could not start connectivity probe")
        return connected

    def _hardware_information(self):
        """Cache immutable hardware identity, retrying incomplete startup reads."""
        with self._hardware_information_lock:
            cached = self._hardware_information_cache
            if cached is not None and (all(value is not None for value in cached.values())
                                       or time.monotonic() - self._hardware_information_at < 5):
                return dict(cached)
            self._hardware_information_cache = {
                "board_model": self._get_board_model(),
                "cpu_model": self._get_cpu_model(),
                "cpu_cores": self._get_cpu_cores(),
                "ram_total_mb": self._get_ram_total_mb(),
            }
            self._hardware_information_at = time.monotonic()
            return dict(self._hardware_information_cache)

    def _has_internet_access(self):
        """Check whether outbound internet connectivity is currently available."""
        try:
            with socket.create_connection(("clients3.google.com", 443), timeout=2.0):
                return True
        except Exception:
            return False

    def _get_board_model(self):
        """Return the board model string from common device-tree locations."""
        candidates = [
            "/proc/device-tree/model",
            "/sys/firmware/devicetree/base/model",
        ]
        for path in candidates:
            try:
                if os.path.exists(path):
                    with open(path, "rb") as f:
                        raw = f.read()
                    value = raw.replace(b"\x00", b"").decode("utf-8").strip()
                    if value:
                        return value
            except Exception:
                logging.debug("[pwnagotchlink] board model read failed for %s", path, exc_info=True)

        return None

    def _get_cpu_model(self):
        """Prefer the board/CPU name, never the numeric per-core processor index."""
        try:
            with open("/proc/cpuinfo", "r") as f:
                fields = {}
                for line in f:
                    key, separator, value = line.partition(":")
                    if not separator:
                        continue
                    key, value = key.strip().lower(), value.strip()
                    if (key in ("model", "model name", "processor", "hardware") and value
                            and not value.isdecimal()):
                        fields.setdefault(key, value)

            # Raspberry Pi exposes the human-readable board name as "Model"
            # and only the SoC as "Hardware"; x86 uses "model name".
            for key in ("model", "model name", "processor", "hardware"):
                if key in fields:
                    return fields[key]
        except Exception:
            logging.debug("[pwnagotchlink] cpu model read failed", exc_info=True)

        return None

    def _get_cpu_cores(self):
        """Return the number of CPU cores when it can be determined."""
        try:
            count = os.cpu_count()
            if count is not None:
                return int(count)
        except Exception:
            logging.debug("[pwnagotchlink] cpu core count failed", exc_info=True)

        return None

    def _get_cpu_frequency_mhz(self):
        """Return the CPU frequency in MHz using sysfs or cpuinfo fallbacks."""
        candidates = [
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
            "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_cur_freq",
            "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq",
        ]

        for path in candidates:
            try:
                if os.path.exists(path):
                    with open(path, "r") as f:
                        raw = f.read().strip()
                    if raw:
                        return int(int(raw) / 1000)
            except Exception:
                logging.debug("[pwnagotchlink] cpu frequency read failed for %s", path, exc_info=True)

        try:
            with open("/proc/cpuinfo", "r") as f:
                lines = f.readlines()

            for line in lines:
                if ":" not in line:
                    continue

                key, value = line.split(":", 1)
                key = key.strip().lower()
                value = value.strip()

                if key == "cpu mhz":
                    return int(float(value))
        except Exception:
            logging.debug("[pwnagotchlink] cpu frequency fallback failed", exc_info=True)

        return None

    def _get_ram_total_mb(self):
        """Return total system memory in megabytes."""
        try:
            with open("/proc/meminfo", "r") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            kb = int(parts[1])
                            return int(kb / 1024)
        except Exception:
            logging.debug("[pwnagotchlink] ram total read failed", exc_info=True)

        return None

    # -------------------------------------------------------------------------
    # HELPERS
    # -------------------------------------------------------------------------

    def _parse_parenthesized(self, s):
        """Parse counters formatted as 'current (total)' or a single integer string."""
        m = re.match(r"(\d+)\s*\((\d+)\)", s.strip())
        if m:
            return (int(m.group(1)), int(m.group(2)))
        m2 = re.match(r"^(\d+)$", s.strip())
        if m2:
            return (int(m2.group(1)), None)
        return None

    def _format_access_point_name(self, access_point):
        """Return the most useful human-readable name for an access point object."""
        if access_point is None:
            return None

        try:
            if isinstance(access_point, dict):
                for key in ("hostname", "ssid", "name"):
                    value = access_point.get(key)
                    if value:
                        return str(value)

            if hasattr(access_point, "get"):
                for key in ("hostname", "ssid", "name"):
                    try:
                        value = access_point.get(key)
                        if value:
                            return str(value)
                    except Exception:
                        pass

            for attr in ("hostname", "ssid", "name"):
                try:
                    value = getattr(access_point, attr, None)
                    if value:
                        return str(value)
                except Exception:
                    pass

            return str(access_point)
        except Exception:
            logging.debug("[pwnagotchlink] access point name format failed", exc_info=True)
            return None

    def _coalesce(self, *values):
        """Return the first non-empty value from the provided candidates."""
        for value in values:
            if value is None:
                continue
            if isinstance(value, str) and value.strip() == "":
                continue
            return value
        return None

    def _safe_int(self, value):
        """Convert a value to int and return None when conversion fails."""
        try:
            if value is None:
                return None
            return int(value)
        except Exception:
            return None

    def _safe_float(self, value):
        """Convert a value to float and return None when conversion fails."""
        try:
            if value is None:
                return None
            return float(value)
        except Exception:
            return None

    def _normalize_mac(self, value):
        """Normalize a MAC address to lowercase colon-separated notation."""
        if value is None:
            return None

        s = str(value).strip().lower()
        if not s:
            return None

        s = s.replace("-", "").replace(":", "").replace(".", "")
        if len(s) != 12 or not re.match(r"^[0-9a-f]{12}$", s):
            return None

        return ":".join(s[i:i + 2] for i in range(0, 12, 2))

    def _normalize_first_mac(self, *values):
        """Return the first candidate that can be normalized as a MAC address."""
        for value in values:
            mac = self._normalize_mac(value)
            if mac:
                return mac
        return None

    def _extract_mac_from_text(self, value):
        """Extract and normalize the first MAC-like token found in free-form text."""
        if value is None:
            return None

        s = str(value).strip().lower()
        if not s:
            return None

        m = re.search(r"(?<![0-9a-f])(?:[0-9a-f]{2}[:.-]?){5}[0-9a-f]{2}(?![0-9a-f])", s)
        if not m:
            return None

        return self._normalize_mac(m.group(0))
