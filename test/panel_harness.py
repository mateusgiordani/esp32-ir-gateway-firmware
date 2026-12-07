"""Local stateful HTTP harness serving the exact embedded HTML/CSS/JS from src/html_templates.cpp.

Usage (single command on loopback):
    python test/panel_harness.py --port 8765
    python test/panel_harness.py --port 8765 --mode ap
    python test/panel_harness.py --port 8765 --mode ap --strict-ap-host
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import http.cookies
import json
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PROTOCOLS = {
    "NEC": [32],
    "SAMSUNG": [32],
    "SONY": [12, 15, 20],
    "JVC": [16],
    "PANASONIC": [48],
}
IR_SAVED_MAX = 16
IR_NAME_MAX = 16
IR_RX_BUFFER = 1024
IR_RX_TIMEOUT_MS = 50
IR_RAW_MAX_LEN = 448
IR_RAW_CARRIER_KHZ = 38
SESSION_MAX_COUNT = 8
PANEL_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


def extract_embedded_assets(repo_root: Path) -> dict[str, str]:
    source = (repo_root / "src" / "html_templates.cpp").read_text(encoding="utf-8")
    assets: dict[str, str] = {}
    for var_name, delim in (
        ("HTML_PANEL", "HTML"),
        ("PANEL_CSS", "CSS"),
        ("PANEL_JS", "JS"),
    ):
        pattern = rf'const char {var_name}\[\] = R"{delim}\((.*?)\){delim}";'
        match = re.search(pattern, source, re.DOTALL)
        if not match:
            raise RuntimeError(f"Nao foi possivel extrair {var_name} de src/html_templates.cpp")
        assets[var_name] = match.group(1)
    return assets


def valid_signal_name(name: str) -> bool:
    if not isinstance(name, str) or not (1 <= len(name) <= IR_NAME_MAX):
        return False
    if name[0] == " " or name[-1] == " ":
        return False
    return all(32 <= ord(ch) < 127 for ch in name)


def valid_wifi(ssid: str, password: str) -> bool:
    if not isinstance(ssid, str) or not isinstance(password, str):
        return False
    if not (1 <= len(ssid) <= 32) or len(password) > 64 or (0 < len(password) < 8):
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in ssid + password):
        return False
    if len(password) == 64 and not re.fullmatch(r"[0-9a-fA-F]{64}", password):
        return False
    return True


def valid_admin_password(password: str) -> bool:
    return (
        isinstance(password, str)
        and 8 <= len(password) <= 64
        and all(32 <= ord(ch) < 127 for ch in password)
    )


def parse_ir_command(data: dict) -> tuple[str, str, int] | None:
    if not isinstance(data, dict):
        return None
    proto = data.get("protocol")
    val_text = data.get("value")
    bits = data.get("bits")
    if (
        not isinstance(proto, str)
        or proto not in PROTOCOLS
        or not isinstance(val_text, str)
        or isinstance(bits, bool)
        or not isinstance(bits, int)
        or bits not in PROTOCOLS[proto]
    ):
        return None
    cleaned = val_text[2:] if val_text.lower().startswith("0x") else val_text
    if not re.fullmatch(r"[0-9a-fA-F]{1,16}", cleaned):
        return None
    int_val = int(cleaned, 16)
    if bits < 64 and (int_val >> bits) != 0:
        return None
    return proto, format(int_val, "X"), bits


class GatewaySimState:
    def __init__(
        self,
        mode: str = "sta",
        host_ip: str = "127.0.0.1",
        port: int = 8765,
        strict_ap_host: bool = False,
    ):
        self.lock = threading.Lock()
        self.mode = mode  # "ap" or "sta"
        self.host_ip = host_ip
        self.port = port
        self.strict_ap_host = strict_ap_host
        self.host_name = "esp32ir-sim00204"
        self.wifi_connected = mode == "sta"
        self.wifi_ssid = "Bancada-2G" if mode == "sta" else ""
        self.ap_fallback_reason = "Sem credenciais Wi-Fi salvas" if mode == "ap" else ""
        self.rssi = -58
        self.boot_time = time.monotonic()
        self.api_token = secrets.token_hex(32)
        self.trusted_lan = ["127.0.0.1/32"]
        self.trusted_peer_override = True

        # Admin auth (PBKDF2-HMAC-SHA256 with salt, disabled by default)
        self.auth_enabled = False
        self.auth_corrupted = False
        self.admin_salt = b""
        self.admin_hash = b""
        # Per-peer login rate limiter: peer_ip -> {"failures": int, "lock_until": float}
        self.login_buckets: dict[str, dict] = {}

        # Sessions: sid -> {"csrf": str, "authenticated": bool, "last": float}
        self.sessions: dict[str, dict] = {}

        # IR service state
        self.capture_state = "idle"
        self.capture_deadline = 0.0
        self.captured: dict | None = None
        self.capture_diag: dict = self._empty_diag()
        self.storage_fail_mode = ""  # "", "storage_error", "raw_too_large"
        self.driver_send_result = "sent"  # "sent", "busy", "rejected"
        self.signals: list[dict] = []

    def _empty_diag(self) -> dict:
        return {
            "code": "",
            "protocol": "",
            "bits": 0,
            "pulses": 0,
            "hw_overflow": False,
            "rx_buffer": IR_RX_BUFFER,
            "raw_max_pulses": IR_RAW_MAX_LEN,
        }

    def set_admin_password(self, password: str) -> None:
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 10000, dklen=32)
        self.admin_salt = salt
        self.admin_hash = digest
        self.auth_enabled = True
        self.auth_corrupted = False
        self.login_buckets.clear()

    def verify_admin_password(self, password: str) -> bool:
        if self.auth_corrupted or not self.auth_enabled:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), self.admin_salt, 10000, dklen=32
        )
        return hmac.compare_digest(digest, self.admin_hash)

    def disable_admin_password(self) -> None:
        self.auth_enabled = False
        self.auth_corrupted = False
        self.admin_salt = b""
        self.admin_hash = b""
        self.login_buckets.clear()

    def retry_after(self, peer: str) -> int:
        bucket = self.login_buckets.get(peer)
        if not bucket:
            return 0
        rem = bucket["lock_until"] - time.monotonic()
        return max(0, int(rem + 0.999)) if rem > 0 else 0

    def record_login_failure(self, peer: str) -> int:
        bucket = self.login_buckets.setdefault(peer, {"failures": 0, "lock_until": 0.0})
        bucket["failures"] = min(10, bucket["failures"] + 1)
        delays = {1: 2, 2: 4, 3: 8, 4: 16}
        delay = delays.get(bucket["failures"], 30)
        bucket["lock_until"] = time.monotonic() + delay
        return delay

    def record_login_success(self, peer: str) -> None:
        self.login_buckets.pop(peer, None)

    def _evict_if_full(self) -> None:
        if len(self.sessions) < SESSION_MAX_COUNT:
            return
        anons = [(k, v["last"]) for k, v in self.sessions.items() if not v["authenticated"]]
        if anons:
            victim = min(anons, key=lambda item: item[1])[0]
        else:
            victim = min(self.sessions.items(), key=lambda item: item[1]["last"])[0]
        del self.sessions[victim]

    def get_session(self, sid: str | None) -> dict | None:
        now = time.monotonic()
        expired = [k for k, v in self.sessions.items() if now - v["last"] >= 1800]
        for k in expired:
            del self.sessions[k]
        if not sid or sid not in self.sessions:
            return None
        self.sessions[sid]["last"] = now
        return self.sessions[sid]

    def ensure_session(self, sid: str | None) -> tuple[str, dict, bool]:
        existing = self.get_session(sid)
        if existing and sid:
            return sid, existing, False
        self._evict_if_full()
        new_sid = secrets.token_hex(16)
        entry = {"csrf": secrets.token_hex(16), "authenticated": False, "last": time.monotonic()}
        self.sessions[new_sid] = entry
        return new_sid, entry, True

    def rotate_authenticate(self, old_sid: str | None) -> tuple[str, dict]:
        if old_sid and old_sid in self.sessions:
            del self.sessions[old_sid]
        self._evict_if_full()
        new_sid = secrets.token_hex(16)
        entry = {"csrf": secrets.token_hex(16), "authenticated": True, "last": time.monotonic()}
        self.sessions[new_sid] = entry
        return new_sid, entry

    def capture_status_dict(self) -> dict:
        now = time.monotonic()
        rem_ms = 0
        if self.capture_state == "waiting":
            if now >= self.capture_deadline:
                self.capture_state = "timeout"
                if not self.capture_diag.get("code"):
                    self.capture_diag["code"] = "no_signal"
            else:
                rem_ms = int((self.capture_deadline - now) * 1000)
        cap_obj = {"valid": False}
        if self.captured:
            cap_obj = {"valid": True, **self.captured}
        return {
            "state": self.capture_state,
            "remaining_ms": rem_ms,
            "captured": cap_obj,
            "diagnostic": dict(self.capture_diag),
        }

    def allowed_hosts(self) -> set[str]:
        if self.mode == "ap":
            hosts = {"192.168.4.1", "192.168.4.1:80", f"192.168.4.1:{self.port}"}
            if not self.strict_ap_host:
                hosts.update({f"{self.host_ip}:{self.port}", self.host_ip, f"localhost:{self.port}", "localhost"})
            return {h.lower() for h in hosts}
        hosts = {
            f"{self.host_ip}:{self.port}",
            self.host_ip,
            f"localhost:{self.port}",
            "localhost",
            f"{self.host_name}.local",
            f"{self.host_name}.local:80",
            f"{self.host_name}.local:{self.port}",
        }
        return {h.lower() for h in hosts}


def make_handler(assets: dict[str, str], sim: GatewaySimState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            pass

        def _cookie_header(self, sid: str, clear: bool = False) -> tuple[str, str]:
            if clear:
                return ("Set-Cookie", "ir_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
            return ("Set-Cookie", f"ir_sid={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=1800")

        def _send(self, code: int, ctype: str, body: bytes | str, extra_headers=None) -> None:
            raw = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", PANEL_CSP)
            for k, v in (extra_headers or []):
                self.send_header(k, v)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _json(self, code: int, obj: dict | list, extra_headers=None) -> None:
            self._send(code, "application/json", json.dumps(obj), extra_headers)

        def _err(self, code: int, reason: str, bearer: bool = False, extra=None) -> None:
            hdrs = list(extra or [])
            if code == 401 and bearer:
                hdrs.append(("WWW-Authenticate", "Bearer"))
            self._json(code, {"error": reason}, hdrs)

        def _cookie_sid(self) -> str | None:
            raw = self.headers.get("Cookie", "")
            if not raw:
                return None
            jar = http.cookies.SimpleCookie()
            jar.load(raw)
            morsel = jar.get("ir_sid")
            return morsel.value if morsel else None

        def _peer_key(self) -> str:
            return self.headers.get("X-Harness-Peer") or self.client_address[0]

        def _host_and_origin_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            allowed = sim.allowed_hosts()
            if host not in allowed:
                return False
            origin = self.headers.get("Origin")
            if origin is not None:
                norm = origin.strip().lower()
                if norm not in {f"http://{h}" for h in allowed}:
                    return False
            sfs = self.headers.get("Sec-Fetch-Site")
            if sfs is not None and sfs.strip().lower() not in {"same-origin", "none"}:
                return False
            return True

        def _read_body(self, limit: int) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._err(400, "incomplete_body")
                return None
            if length > limit:
                self._err(413, "body_too_large")
                return None
            return self.rfile.read(length) if length > 0 else b""

        def _check_api_bearer(self) -> bool:
            if sim.mode != "sta":
                self._err(404, "not_found")
                return False
            host = (self.headers.get("Host") or "").strip().lower()
            if not sim.trusted_peer_override or host not in sim.allowed_hosts():
                self._err(403, "forbidden")
                return False
            if self.headers.get("Origin") is not None:
                self._err(403, "forbidden")
                return False
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer ") or not hmac.compare_digest(auth[7:], sim.api_token):
                self._err(401, "unauthorized", bearer=True)
                return False
            return True

        def _check_panel(self, mutating: bool, requires_auth: bool) -> tuple[bool, list[tuple[str, str]]]:
            if not sim.trusted_peer_override or not self._host_and_origin_ok():
                self._err(403, "forbidden")
                return False, []
            if self.headers.get("Authorization") is not None:
                self._json(
                    403,
                    {
                        "error": "use_app_or_panel_login",
                        "message": "Use o app na API ou entre no painel pela sessao web.",
                    },
                )
                return False, []
            if sim.auth_corrupted and (mutating or requires_auth):
                self._json(
                    503,
                    {
                        "error": "auth_corrupted",
                        "message": "Configuracao de senha admin corrompida na NVS. Execute admin reset pela USB.",
                    },
                )
                return False, []
            sid = self._cookie_sid()
            sess = sim.get_session(sid)
            if mutating:
                csrf = self.headers.get("X-CSRF-Token", "")
                if not sess or not hmac.compare_digest(csrf, sess["csrf"]):
                    self._err(403, "forbidden")
                    return False, []
            if sim.auth_enabled and requires_auth:
                if not sess or not sess["authenticated"]:
                    self._err(401, "login_required")
                    return False, []
            refresh_hdrs = [self._cookie_header(sid)] if (sid and sess and sess["authenticated"]) else []
            return True, refresh_hdrs

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            with sim.lock:
                if path == "/__harness/info":
                    self._json(
                        200,
                        {
                            "mode": sim.mode,
                            "api_token": sim.api_token,
                            "auth_enabled": sim.auth_enabled,
                            "auth_corrupted": sim.auth_corrupted,
                            "wifi_ssid": sim.wifi_ssid,
                            "trusted_lan": sim.trusted_lan,
                            "signals_count": len(sim.signals),
                            "sessions_count": len(sim.sessions),
                        },
                    )
                    return

                if path == "/":
                    if not sim.trusted_peer_override or not self._host_and_origin_ok():
                        self._err(403, "forbidden")
                        return
                    if self.headers.get("Authorization") is not None:
                        self._send(
                            403,
                            "text/plain; charset=utf-8",
                            "Use o app na API ou entre no painel pela sessao web.",
                        )
                        return
                    hdrs = []
                    if not sim.auth_corrupted:
                        sid, sess, created = sim.ensure_session(self._cookie_sid())
                        if created or sess["authenticated"]:
                            hdrs.append(self._cookie_header(sid))
                    self._send(200, "text/html; charset=utf-8", assets["HTML_PANEL"], hdrs)
                    return

                if path == "/app.css":
                    if not sim.trusted_peer_override or not self._host_and_origin_ok():
                        self._err(403, "forbidden")
                        return
                    self._send(200, "text/css; charset=utf-8", assets["PANEL_CSS"])
                    return

                if path == "/app.js":
                    if not sim.trusted_peer_override or not self._host_and_origin_ok():
                        self._err(403, "forbidden")
                        return
                    self._send(200, "application/javascript; charset=utf-8", assets["PANEL_JS"])
                    return

                if path == "/panel/state":
                    ok, _ = self._check_panel(mutating=False, requires_auth=False)
                    if not ok:
                        return
                    hdrs = []
                    sess = None
                    if not sim.auth_corrupted:
                        sid, sess, created = sim.ensure_session(self._cookie_sid())
                        if created or sess["authenticated"]:
                            hdrs.append(self._cookie_header(sid))
                    resp = {
                        "mode": sim.mode,
                        "host_name": sim.host_name,
                        "ip": "192.168.4.1" if sim.mode == "ap" else sim.host_ip,
                        "ap_ssid": sim.host_name,
                        "ap_ip": "192.168.4.1",
                        "auth_corrupted": sim.auth_corrupted,
                        "auth_enabled": True if sim.auth_corrupted else sim.auth_enabled,
                        "authenticated": False if sim.auth_corrupted else (sess["authenticated"] if (sim.auth_enabled and sess) else True),
                        "retry_after": sim.retry_after(self._peer_key()),
                        "limits": {
                            "max_signals": IR_SAVED_MAX,
                            "max_name": IR_NAME_MAX,
                            "rx_buffer": IR_RX_BUFFER,
                            "rx_timeout_ms": IR_RX_TIMEOUT_MS,
                            "raw_max_pulses": IR_RAW_MAX_LEN,
                            "raw_freq_khz": IR_RAW_CARRIER_KHZ,
                        },
                    }
                    if not sim.auth_corrupted and sess:
                        resp["csrf_token"] = sess["csrf"]
                    if sim.mode == "ap" and sim.ap_fallback_reason:
                        resp["last_disconnect_reason"] = sim.ap_fallback_reason
                    if not sim.auth_corrupted and (not sim.auth_enabled or (sess and sess["authenticated"])):
                        resp["wifi_connected"] = sim.mode == "sta" and sim.wifi_connected
                        resp["wifi_ssid"] = sim.wifi_ssid
                        if sim.mode == "sta":
                            resp["rssi"] = sim.rssi
                            resp["uptime"] = int(time.monotonic() - sim.boot_time)
                        resp["has_token"] = len(sim.api_token) == 64
                        resp["trusted_lan_count"] = len(sim.trusted_lan)
                        resp["protocols"] = list(PROTOCOLS.keys())
                        resp["capture"] = sim.capture_status_dict()
                        resp["signals"] = list(sim.signals)
                    self._json(200, resp, hdrs)
                    return

                if path == "/status":
                    if not self._check_api_bearer():
                        return
                    last = {"valid": False}
                    if sim.captured and sim.captured.get("kind", "decoded") == "decoded":
                        last = {
                            "valid": True,
                            "protocol": sim.captured["protocol"],
                            "value": sim.captured["value"],
                            "bits": sim.captured["bits"],
                        }
                    self._json(
                        200,
                        {
                            "api_version": 1,
                            "connected": sim.wifi_connected,
                            "ip": sim.host_ip,
                            "rssi": sim.rssi,
                            "uptime": int(time.monotonic() - sim.boot_time),
                            "last_captured": last,
                        },
                    )
                    return

                if path == "/protocols":
                    if not self._check_api_bearer():
                        return
                    self._json(200, list(PROTOCOLS.keys()))
                    return

                if path == "/learn":
                    if not self._check_api_bearer():
                        return
                    if not sim.captured or sim.captured.get("kind", "decoded") != "decoded":
                        self._send(204, "application/json", "")
                        return
                    out = {
                        "protocol": sim.captured["protocol"],
                        "value": sim.captured["value"],
                        "bits": sim.captured["bits"],
                    }
                    sim.captured = None
                    if sim.capture_state == "captured":
                        sim.capture_state = "idle"
                    self._json(200, out)
                    return

                self._err(404, "not_found")

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            with sim.lock:
                # Simulator control hooks (never exist in firmware)
                if path.startswith("/__harness/"):
                    raw = self._read_body(4096)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8")) if raw else {}
                    if path == "/__harness/inject_ir":
                        if data.get("repeat"):
                            if sim.capture_state == "waiting" and not sim.captured:
                                sim.capture_diag = sim._empty_diag()
                                sim.capture_diag["code"] = "unsupported_protocol"
                                sim.capture_diag["protocol"] = str(data.get("protocol", "NEC"))
                                sim.capture_diag["pulses"] = int(data.get("raw_pulses", 3))
                            self._json(200, {"status": "ignored_repeat"})
                            return
                        if sim.capture_state == "captured":
                            self._json(200, {"status": "ignored_pending_capture"})
                            return
                        if data.get("kind") == "raw":
                            if sim.capture_state != "waiting":
                                self._json(200, {"status": "ignored_non_whitelist_idle"})
                                return
                            pulses = int(data.get("raw_pulses", 0))
                            freq = int(data.get("freq_khz", IR_RAW_CARRIER_KHZ))
                            if pulses < 6 or pulses > IR_RAW_MAX_LEN or freq != IR_RAW_CARRIER_KHZ:
                                self._err(400, "invalid_command")
                                return
                            sim.captured = {
                                "kind": "raw",
                                "protocol": "RAW",
                                "raw_pulses": pulses,
                                "freq_khz": freq,
                                "detected_protocol": str(data.get("detected_protocol", "UNKNOWN")),
                                "detected_bits": int(data.get("detected_bits", 0)),
                            }
                            sim.capture_diag = sim._empty_diag()
                            sim.capture_state = "captured"
                            self._json(200, {"status": "injected_raw"})
                            return
                        parsed = parse_ir_command(data)
                        if not parsed:
                            self._err(400, "invalid_command")
                            return
                        sim.captured = {
                            "kind": "decoded",
                            "protocol": parsed[0],
                            "value": parsed[1],
                            "bits": parsed[2],
                        }
                        sim.capture_diag = sim._empty_diag()
                        if sim.capture_state == "waiting":
                            sim.capture_state = "captured"
                        self._json(200, {"status": "injected"})
                        return
                    if path == "/__harness/inject_diag":
                        sim.captured = None
                        sim.capture_state = str(data.get("state", "error"))
                        sim.capture_diag = sim._empty_diag()
                        sim.capture_diag["code"] = str(data.get("code", ""))
                        sim.capture_diag["protocol"] = str(data.get("protocol", ""))
                        sim.capture_diag["bits"] = int(data.get("bits", 0))
                        sim.capture_diag["pulses"] = int(data.get("pulses", 0))
                        sim.capture_diag["hw_overflow"] = bool(data.get("hw_overflow", False))
                        self._json(200, {"status": "diag_injected"})
                        return
                    if path == "/__harness/set_storage_fail":
                        sim.storage_fail_mode = str(data.get("mode", ""))
                        self._json(200, {"storage_fail_mode": sim.storage_fail_mode})
                        return
                    if path == "/__harness/set_mode":
                        sim.mode = data.get("mode", "sta")
                        sim.wifi_connected = bool(data.get("wifi_connected", sim.mode == "sta"))
                        if "wifi_ssid" in data:
                            sim.wifi_ssid = data["wifi_ssid"]
                        if "reason" in data:
                            sim.ap_fallback_reason = data["reason"]
                        self._json(200, {"mode": sim.mode})
                        return
                    if path == "/__harness/set_driver":
                        sim.driver_send_result = data.get("result", "sent")
                        self._json(200, {"driver": sim.driver_send_result})
                        return
                    if path == "/__harness/set_trusted":
                        sim.trusted_peer_override = bool(data.get("trusted", True))
                        self._json(200, {"trusted": sim.trusted_peer_override})
                        return
                    if path == "/__harness/set_auth_corrupted":
                        sim.auth_corrupted = bool(data.get("corrupted", True))
                        if sim.auth_corrupted:
                            sim.sessions.clear()
                        self._json(200, {"auth_corrupted": sim.auth_corrupted})
                        return
                    if path == "/__harness/reset_rate_limit":
                        sim.login_buckets.clear()
                        self._json(200, {"ok": True})
                        return
                    if path == "/__harness/usb_admin_reset":
                        sim.disable_admin_password()
                        sim.sessions.clear()
                        self._json(200, {"auth_enabled": False, "auth_corrupted": False})
                        return
                    self._err(404, "not_found")
                    return

                if path == "/send":
                    if not self._check_api_bearer():
                        return
                    if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                        self._err(415, "json_required")
                        return
                    raw = self._read_body(256)
                    if raw is None:
                        return
                    try:
                        data = json.loads(raw.decode("utf-8"))
                    except Exception:
                        self._err(400, "invalid_command")
                        return
                    if not isinstance(data, dict) or len(data) != 3 or not parse_ir_command(data):
                        self._err(400, "invalid_command")
                        return
                    if sim.driver_send_result == "busy":
                        self._err(503, "transceiver_busy")
                    elif sim.driver_send_result == "rejected":
                        self._err(422, "send_rejected")
                    else:
                        self._json(200, {"status": "success"})
                    return

                if path == "/login":
                    ok, _ = self._check_panel(mutating=True, requires_auth=False)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    if not sim.auth_enabled:
                        self._json(200, {"authenticated": True})
                        return
                    peer = self._peer_key()
                    retry = sim.retry_after(peer)
                    if retry > 0:
                        self._json(429, {"error": "rate_limited", "retry_after": retry},
                                   [("Retry-After", str(retry))])
                        return
                    pwd = data.get("password", "")
                    if not sim.verify_admin_password(pwd):
                        wait_s = sim.record_login_failure(peer)
                        self._json(401, {"error": "wrong_password", "retry_after": wait_s},
                                   [("Retry-After", str(wait_s))])
                        return
                    sim.record_login_success(peer)
                    new_sid, entry = sim.rotate_authenticate(self._cookie_sid())
                    self._json(
                        200,
                        {"authenticated": True, "csrf_token": entry["csrf"]},
                        [self._cookie_header(new_sid)],
                    )
                    return

                if path == "/logout":
                    ok, _ = self._check_panel(mutating=True, requires_auth=False)
                    if not ok:
                        return
                    sid = self._cookie_sid()
                    if sid and sid in sim.sessions:
                        del sim.sessions[sid]
                    self._json(200, {"authenticated": False}, [self._cookie_header("", clear=True)])
                    return

                if path == "/panel/ir/learn/start":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    sim.captured = None
                    sim.capture_diag = sim._empty_diag()
                    sim.capture_state = "waiting"
                    sim.capture_deadline = time.monotonic() + 15.0
                    self._json(200, sim.capture_status_dict(), refresh)
                    return

                if path == "/panel/ir/learn/cancel":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    if sim.capture_state == "captured":
                        sim.captured = None
                    sim.capture_state = "idle"
                    sim.capture_diag = sim._empty_diag()
                    self._json(200, sim.capture_status_dict(), refresh)
                    return

                if path == "/panel/ir/send":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    if not parse_ir_command(data):
                        self._err(400, "invalid_command")
                        return
                    if sim.driver_send_result == "busy":
                        self._err(503, "transceiver_busy")
                    elif sim.driver_send_result == "rejected":
                        self._err(422, "send_rejected")
                    else:
                        self._json(200, {"status": "success"}, refresh)
                    return

                if path == "/panel/ir/signals/send":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    name = data.get("name", "")
                    match = next((s for s in sim.signals if s["name"].lower() == name.lower()), None)
                    if not match:
                        self._err(404, "signal_not_found")
                        return
                    if sim.driver_send_result == "busy":
                        self._err(503, "transceiver_busy")
                    elif sim.driver_send_result == "rejected":
                        self._err(422, "send_rejected")
                    else:
                        self._json(200, {"status": "success"}, refresh)
                    return

                if path == "/panel/ir/signals/delete":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    name = data.get("name", "")
                    idx = next((i for i, s in enumerate(sim.signals) if s["name"].lower() == name.lower()), -1)
                    if idx < 0:
                        self._err(404, "signal_not_found")
                        return
                    sim.signals.pop(idx)
                    self._json(200, {"status": "deleted"}, refresh)
                    return

                if path == "/panel/ir/signals":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    name = data.get("name", "")
                    if not valid_signal_name(name):
                        self._err(400, "invalid_name")
                        return
                    overwrite = bool(data.get("overwrite", False))
                    if data.get("from_capture"):
                        if not sim.captured:
                            self._err(400, "no_capture")
                            return
                        if sim.storage_fail_mode == "storage_error":
                            sim.capture_diag["code"] = "storage_error"
                            self._err(503, "storage_error")
                            return
                        if sim.storage_fail_mode == "raw_too_large":
                            sim.capture_diag["code"] = "storage_error"
                            self._err(400, "raw_too_large")
                            return
                        rec = {"name": name, **sim.captured}
                    else:
                        if sim.storage_fail_mode == "storage_error":
                            self._err(503, "storage_error")
                            return
                        parsed = parse_ir_command(data)
                        if not parsed:
                            self._err(400, "invalid_command")
                            return
                        rec = {"kind": "decoded", "name": name, "protocol": parsed[0], "value": parsed[1], "bits": parsed[2]}
                    idx = next((i for i, s in enumerate(sim.signals) if s["name"].lower() == name.lower()), -1)
                    if idx >= 0 and not overwrite:
                        self._err(409, "duplicate_name")
                        return
                    if idx < 0 and len(sim.signals) >= IR_SAVED_MAX:
                        self._err(409, "storage_full")
                        return
                    if idx >= 0:
                        sim.signals[idx] = rec
                        if data.get("from_capture") and sim.capture_state == "captured":
                            sim.capture_state = "idle"
                            if sim.capture_diag.get("code") == "storage_error":
                                sim.capture_diag = sim._empty_diag()
                        self._json(200, {"status": "updated", "name": name, "count": len(sim.signals), "max": IR_SAVED_MAX}, refresh)
                    else:
                        sim.signals.append(rec)
                        if data.get("from_capture") and sim.capture_state == "captured":
                            sim.capture_state = "idle"
                            if sim.capture_diag.get("code") == "storage_error":
                                sim.capture_diag = sim._empty_diag()
                        self._json(201, {"status": "saved", "name": name, "count": len(sim.signals), "max": IR_SAVED_MAX}, refresh)
                    return

                if path == "/panel/wifi/ap":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    if data.get("confirm") is not True:
                        self._err(400, "confirm_required")
                        return
                    sim.mode = "ap"
                    sim.wifi_connected = False
                    sim.ap_fallback_reason = "Modo AP de recuperacao solicitado"
                    self._json(200, {"status": "restarting_ap", "ap_ssid": sim.host_name, "ap_ip": "192.168.4.1"}, refresh)
                    return

                if path == "/panel/wifi":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    ssid = data.get("ssid", "")
                    pwd = data.get("password", "")
                    if not valid_wifi(ssid, pwd):
                        self._err(400, "invalid_wifi_fields")
                        return
                    sim.wifi_ssid = ssid
                    if pwd == "wrongpass-fail":
                        sim.mode = "ap"
                        sim.wifi_connected = False
                        sim.ap_fallback_reason = "Falha de autenticacao Wi-Fi (confira a senha)"
                    else:
                        sim.mode = "sta"
                        sim.wifi_connected = True
                        sim.ap_fallback_reason = ""
                    self._json(
                        200,
                        {
                            "status": "saved",
                            "restarting": True,
                            "delay_ms": 2500,
                            "host_name": sim.host_name,
                            "mdns": f"http://{sim.host_name}.local/",
                            "ap_ssid": sim.host_name,
                            "ap_ip": "192.168.4.1",
                        },
                        refresh,
                    )
                    return

                if path == "/panel/auth":
                    ok, _ = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    action = data.get("action")
                    if sim.auth_enabled and not sim.verify_admin_password(data.get("current_password", "")):
                        self._err(401, "wrong_password")
                        return
                    if action == "disable":
                        sim.disable_admin_password()
                        self._json(200, {"auth_enabled": False})
                        return
                    if action == "set":
                        new_pwd = data.get("new_password", "")
                        if not valid_admin_password(new_pwd):
                            self._err(400, "invalid_password")
                            return
                        sim.set_admin_password(new_pwd)
                        sim.sessions.clear()
                        new_sid, entry = sim.rotate_authenticate(None)
                        self._json(
                            200,
                            {"auth_enabled": True, "authenticated": True, "csrf_token": entry["csrf"]},
                            [self._cookie_header(new_sid)],
                        )
                        return
                    self._err(400, "invalid_password")
                    return

                if path == "/panel/token/rotate":
                    ok, refresh = self._check_panel(mutating=True, requires_auth=True)
                    if not ok:
                        return
                    raw = self._read_body(512)
                    if raw is None:
                        return
                    data = json.loads(raw.decode("utf-8"))
                    if data.get("confirm") is not True:
                        self._err(400, "confirm_required")
                        return
                    sim.api_token = secrets.token_hex(32)
                    self._json(200, {"status": "rotated", "token": sim.api_token, "one_time": True}, refresh)
                    return

                self._err(404, "not_found")

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description="Harness local HTTP do painel embarcado ESP32 IR")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--mode", choices=["ap", "sta"], default="sta")
    parser.add_argument("--strict-ap-host", action="store_true",
                        help="No modo AP aceita apenas Host 192.168.4.1 (como na placa)")
    parser.add_argument("--admin-password", default="")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[1]
    assets = extract_embedded_assets(repo_root)
    sim = GatewaySimState(
        mode=args.mode,
        host_ip=args.host,
        port=args.port,
        strict_ap_host=args.strict_ap_host,
    )
    if args.admin_password:
        sim.set_admin_password(args.admin_password)

    httpd = ThreadingHTTPServer((args.host, args.port), make_handler(assets, sim))
    print(f"HARNESS READY http://{args.host}:{args.port}/ (mode={args.mode})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
