"""Minimal Python 3 stdlib-only Chrome DevTools Protocol (CDP) helper.

Implements an RFC 6455 WebSocket client over stdlib `socket`, `hashlib`,
`base64`, `struct`, `json`, and `urllib.request` to drive headless Chromium
without third-party packages.

Environment variables:
  CHROMIUM_BIN         Path to Chromium binary (default: /usr/bin/chromium)
  CHROMIUM_NO_SANDBOX  Set to "1" to pass --no-sandbox to Chromium
"""

from __future__ import annotations

import base64
from collections import deque
import hashlib
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.request
from typing import Any


_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class CDPError(RuntimeError):
    """Raised on CDP protocol or command error."""


class WebSocketClient:
    """Minimal RFC 6455 client for local ws://127.0.0.1:<port>/... endpoints."""

    def __init__(self, ws_url: str, timeout: float = 15.0) -> None:
        if not ws_url.startswith("ws://"):
            raise ValueError(f"Unsupported WebSocket URL: {ws_url}")
        rest = ws_url[5:]
        host_port, _, path = rest.partition("/")
        path = "/" + path
        host, _, port_s = host_port.partition(":")
        port = int(port_s) if port_s else 80

        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.settimeout(timeout)
        self._buf = bytearray()

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self._sock.sendall(handshake)

        while b"\r\n\r\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("WebSocket handshake closed prematurely")
            self._buf.extend(chunk)

        hdr_end = self._buf.index(b"\r\n\r\n") + 4
        hdr_bytes = bytes(self._buf[:hdr_end])
        del self._buf[:hdr_end]
        hdr_text = hdr_bytes.decode("latin-1")
        if " 101 " not in hdr_text.splitlines()[0]:
            raise ConnectionError(f"WebSocket upgrade failed: {hdr_text!r}")

        expected = base64.b64encode(
            hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        if expected not in hdr_text:
            raise ConnectionError("Invalid Sec-WebSocket-Accept in handshake")

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._buf)))
            if not chunk:
                raise ConnectionError("WebSocket connection closed")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        frame = bytearray([0x81])  # FIN + text frame
        length = len(payload)
        if length < 126:
            frame.append(0x80 | length)
        elif length < 65536:
            frame.append(0x80 | 126)
            frame.extend(struct.pack("!H", length))
        else:
            frame.append(0x80 | 127)
            frame.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        frame.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        frame.extend(masked)
        self._sock.sendall(bytes(frame))

    def _send_pong(self, payload: bytes) -> None:
        frame = bytearray([0x8A])  # FIN + pong
        length = len(payload)
        frame.append(0x80 | length)
        mask = os.urandom(4)
        frame.extend(mask)
        frame.extend(bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))
        self._sock.sendall(bytes(frame))

    def recv_text(self, timeout: float | None = None) -> str:
        if timeout is not None:
            self._sock.settimeout(timeout)
        fragments: list[bytes] = []
        while True:
            b1, b2 = self._read_exact(2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask = self._read_exact(4) if masked else b""
            data = self._read_exact(length)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))

            if opcode == 0x8:  # close
                raise ConnectionError("WebSocket closed by peer")
            if opcode == 0x9:  # ping
                self._send_pong(data)
                continue
            if opcode == 0xA:  # pong
                continue
            fragments.append(data)
            if fin:
                return b"".join(fragments).decode("utf-8")

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass


class CDPPage:
    """High-level CDP page controller over a single target WebSocket."""

    def __init__(self, ws_url: str, timeout: float = 15.0) -> None:
        self.ws = WebSocketClient(ws_url, timeout=timeout)
        self._msg_id = 0
        self.console_errors: list[str] = []
        self.page_errors: list[str] = []

    def _record_event(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        params = msg.get("params", {})
        if method == "Runtime.exceptionThrown":
            details = params.get("exceptionDetails", {})
            text = details.get("text", "Uncaught exception")
            exc = details.get("exception", {})
            desc = exc.get("description") or exc.get("value") or ""
            self.page_errors.append(f"{text}: {desc}".strip(": "))
        elif method == "Runtime.consoleAPICalled":
            if params.get("type") == "error":
                args = [
                    str(a.get("value") or a.get("description") or a.get("type", ""))
                    for a in params.get("args", [])
                ]
                self.console_errors.append(" ".join(args))
        elif method == "Log.entryAdded":
            entry = params.get("entry", {})
            if entry.get("level") == "error":
                self.console_errors.append(
                    f"[{entry.get('source', 'log')}] {entry.get('text', '')}"
                )

    def call(self, method: str, params: dict[str, Any] | None = None, timeout: float = 15.0) -> dict[str, Any]:
        self._msg_id += 1
        cid = self._msg_id
        payload = {"id": cid, "method": method, "params": params or {}}
        self.ws.send_text(json.dumps(payload))
        deadline = time.monotonic() + timeout
        while True:
            rem = max(0.1, deadline - time.monotonic())
            raw = self.ws.recv_text(timeout=rem)
            msg = json.loads(raw)
            if "id" not in msg:
                self._record_event(msg)
                continue
            if msg["id"] == cid:
                if "error" in msg:
                    raise CDPError(f"{method} failed: {msg['error']}")
                return msg.get("result", {})

    def drain_events(self, wait_s: float = 0.1) -> None:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                raw = self.ws.recv_text(timeout=max(0.02, deadline - time.monotonic()))
                msg = json.loads(raw)
                if "id" not in msg:
                    self._record_event(msg)
            except (TimeoutError, socket.timeout):
                break

    def evaluate(self, expression: str) -> Any:
        res = self.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
        )
        if "exceptionDetails" in res:
            raise CDPError(f"JS exception: {res['exceptionDetails']}")
        return res.get("result", {}).get("value")

    def goto(self, url: str, wait_s: float = 10.0) -> None:
        self.call("Page.navigate", {"url": url})
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            ready = self.evaluate("document.readyState")
            if ready == "complete":
                return
            time.sleep(0.05)
        raise TimeoutError(f"Page did not finish loading: {url}")

    def wait_for(self, js_predicate: str, timeout: float = 10.0, desc: str = "") -> Any:
        deadline = time.monotonic() + timeout
        last_err = None
        while time.monotonic() < deadline:
            self.drain_events(0.02)
            try:
                val = self.evaluate(js_predicate)
                if val:
                    return val
            except Exception as exc:
                last_err = exc
            time.sleep(0.05)
        raise TimeoutError(f"Timed out waiting for {desc or js_predicate}; last_err={last_err}")

    def set_viewport(self, width: int, height: int) -> None:
        self.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": width < 600},
        )

    def close(self) -> None:
        self.ws.close()


class HeadlessChromium:
    """Manages a headless Chromium process with CDP."""

    def __init__(self) -> None:
        self.chromium_bin = os.environ.get("CHROMIUM_BIN") or next(
            (p for p in (shutil.which(n) for n in ("chromium", "google-chrome", "chrome", "chromium-browser")) if p),
            "/usr/bin/google-chrome",
        )
        self.user_data_dir = tempfile.mkdtemp(prefix="blackbox_chromium_")
        self.proc: subprocess.Popen[str] | None = None
        self.debug_port: int | None = None
        self.page: CDPPage | None = None

    def __enter__(self) -> CDPPage:
        args = [
            self.chromium_bin,
            "--headless",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--no-proxy-server",
            "--password-store=basic",
            "--remote-debugging-port=0",
            f"--user-data-dir={self.user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "about:blank",
        ]
        if os.environ.get("CHROMIUM_NO_SANDBOX") == "1" or (hasattr(os, "geteuid") and os.geteuid() == 0):
            args.insert(2, "--no-sandbox")

        env = os.environ.copy()
        # Clear inherited desktop D-Bus socket so headless Chromium does not stall on local HTTP navigation.
        env["DBUS_SESSION_BUS_ADDRESS"] = ""
        self._stderr_lines: deque[str] = deque(maxlen=200)

        try:
            self.proc = subprocess.Popen(
                args,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            assert self.proc.stdout is not None
            deadline = time.monotonic() + 30.0
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                ready, _, _ = select.select([self.proc.stdout], [], [], remaining)
                if not ready:
                    break
                line = self.proc.stdout.readline()
                if not line:
                    if self.proc.poll() is not None:
                        raise RuntimeError(
                            f"Chromium exited early with code {self.proc.returncode}: {''.join(self._stderr_lines)}"
                        )
                    time.sleep(0.05)
                    continue
                self._stderr_lines.append(line)
                m = re.search(r"DevTools listening on ws://127\.0\.0\.1:(\d+)/", line)
                if m:
                    self.debug_port = int(m.group(1))
                    break
            if self.debug_port is None:
                raise RuntimeError(
                    "Timed out waiting for Chromium DevTools port: " + "".join(self._stderr_lines)
                )

            def _drain_chromium_output() -> None:
                assert self.proc is not None and self.proc.stdout is not None
                try:
                    for ln in self.proc.stdout:
                        self._stderr_lines.append(ln)
                except (OSError, ValueError):
                    pass

            threading.Thread(target=_drain_chromium_output, daemon=True).start()

            with urllib.request.urlopen(f"http://127.0.0.1:{self.debug_port}/json/list", timeout=5) as resp:
                targets = json.loads(resp.read().decode("utf-8"))
            page_targets = [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]
            if not page_targets:
                raise RuntimeError(f"No CDP page target found: {targets}")

            self.page = CDPPage(page_targets[0]["webSocketDebuggerUrl"])
            self.page.call("Page.enable")
            self.page.call("Runtime.enable")
            self.page.call("Log.enable")
            return self.page
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_: Any) -> None:
        if self.page is not None:
            self.page.close()
            self.page = None
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            if self.proc.stdout is not None:
                try:
                    self.proc.stdout.close()
                except OSError:
                    pass
        shutil.rmtree(self.user_data_dir, ignore_errors=True)
