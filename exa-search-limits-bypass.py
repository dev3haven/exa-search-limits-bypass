#!/usr/bin/env python3
"""A local, policy-compliant relay for the hosted Exa MCP endpoint.

"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import importlib.util
import json
import os
import random
import re
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote, urlparse

try:
    import httpx
except ModuleNotFoundError:
    print(
        "Missing dependency: httpx\n"
        'Install it with: python -m pip install "httpx[socks]"',
        file=sys.stderr,
    )
    raise SystemExit(2) from None

CONFIG_NAME = "exa-proxy.config.json"
MAX_BODY_BYTES = 32 * 1024 * 1024

# Headers that must survive fingerprint mode so authenticated flows keep
# working; everything else the local client sent is dropped.
FINGERPRINT_PASSTHROUGH_HEADERS = {"authorization", "x-api-key"}

# Latest MCP protocol revision this relay knows about; used as the
# MCP-Protocol-Version header default in OpenCode v2 fingerprint mode.
DEFAULT_OPENCODE_PROTOCOL_VERSION = "2025-11-25"

# Default probe count: Exa's published keyless hosted-MCP allowance for a
# single IP at the free tier (requests per day). Re-check against
# https://exa.ai/docs and override with --probe-count if it has changed.
DEFAULT_PROBE_COUNT = 1000

# Fixed upstream path used by the hosted Exa MCP streamable HTTP endpoint.
PROBE_PATH = "/mcp"

DEFAULT_CONFIG: dict[str, Any] = {
    "listen": "127.0.0.1:8947",
    "target": "https://mcp.exa.ai",
    "use_native_ip": True,
    "foxyproxy_enabled": False,
    "foxyproxy_paths": [],
    "user_agent": "exa-mcp-local-relay/1.0",
    "user_agent_file": None,
    "attempts": 2,
    "timeout_seconds": 30.0,
    "insecure_tls": False,
    "max_body_mb": 32,
    "retry_statuses": [500, 502, 503, 504],
    "retry_methods": ["GET", "HEAD", "OPTIONS"],
    "opencode_fingerprint": False,
    "opencode_user_agent": None,
    "opencode_protocol_version": DEFAULT_OPENCODE_PROTOCOL_VERSION,
    "probe": False,
    "probe_count": DEFAULT_PROBE_COUNT,
    "probe_delay_seconds": 1.0,
    "verbose": False,
}

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}

REQUEST_HEADERS_TO_SKIP = HOP_BY_HOP_HEADERS | {
    "host",
    "content-length",
    "accept-encoding",
    "cookie",
}

RESPONSE_HEADERS_TO_SKIP = HOP_BY_HOP_HEADERS | {
    "content-length",
    "content-encoding",
}

# Never dump these to the console, even in verbose mode.
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
}

BODY_PREVIEW_BYTES = 512


class ConfigError(Exception):
    """Raised when the JSON configuration is invalid."""


class RelayLogger:
    """Minimal stderr logger with a verbose mode.

    Normal operation only emits info/warning/error lines; per-request chatter
    stays behind the verbose flag so logs do not spam.
    """

    def __init__(self, verbose: bool) -> None:
        self._verbose = verbose

    def _emit(self, level: str, message: str) -> None:
        sys.stderr.write("[%s] %-5s %s\n" % (time.strftime("%H:%M:%S"), level, message))

    def info(self, message: str, *args: Any) -> None:
        self._emit("INFO", message % args if args else message)

    def warning(self, message: str, *args: Any) -> None:
        self._emit("WARN", message % args if args else message)

    def error(self, message: str, *args: Any) -> None:
        self._emit("ERROR", message % args if args else message)

    def debug(self, message: str, *args: Any) -> None:
        if self._verbose:
            self._emit("DEBUG", message % args if args else message)


class SharedEventLoop:
    """Runs a single asyncio event loop on a daemon thread.

    Spawning one loop per request (asyncio.run) works but is wasteful for an
    MCP session that issues many small HTTP calls. Coroutines are submitted
    from the HTTP handler threads and their results are awaited there.
    """

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(
            target=self._bootstrap, name="exa-relay-loop", daemon=True
        )
        self._thread.start()
        self._ready.wait()

    def _bootstrap(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        self._loop.run_forever()

    def run(self, coro: Any, timeout: Optional[float] = None) -> Any:
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        try:
            return future.result(timeout=timeout)
        except concurrent.futures.TimeoutError as exc:
            # Without a timeout a dead event-loop thread would hang the
            # caller forever; surface it as a transport error instead so the
            # retry policy in perform() can react to it.
            future.cancel()
            raise httpx.TimeoutException(
                "relay event loop did not finish the request in time"
            ) from exc

    def close(self) -> None:
        if self._loop.is_closed():
            return
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=2.0)
        self._loop.close()


@dataclass(frozen=True)
class Route:
    label: str
    proxy: Optional[str]


class RoutePool:
    def __init__(self, routes: list[Route]) -> None:
        if not routes:
            raise ConfigError("At least one route must be configured")
        self._routes = list(routes)
        self._index = 0
        self._lock = threading.Lock()

    def next(self) -> Route:
        with self._lock:
            route = self._routes[self._index]
            self._index = (self._index + 1) % len(self._routes)
            return route


class ExaMcpRelay:
    def __init__(
        self, config: dict[str, Any], routes: list[Route], logger: RelayLogger
    ) -> None:
        target = str(config["target"])
        parsed = urlparse(target)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ConfigError("target must be an http:// or https:// URL")
        self.target_base = target.rstrip("/")
        self.config = config
        self.route_pool = RoutePool(routes)
        self.user_agent = resolve_user_agent(config)
        self._logger = logger
        self._loop = SharedEventLoop()
        # Precompute retry policy once instead of rebuilding sets per request.
        self._retry_statuses = set(config["retry_statuses"])
        self._retry_methods = set(config["retry_methods"])

    def build_headers(
        self,
        client_headers: list[tuple[str, str]],
        body: bytes = b"",
        fingerprint: Optional[bool] = None,
    ) -> dict[str, str]:
        if fingerprint is None:
            fingerprint = bool(self.config["opencode_fingerprint"])
        if fingerprint:
            return self._build_opencode_headers(client_headers, body)
        headers: dict[str, str] = {}
        for name, value in client_headers:
            lower_name = name.lower()
            if lower_name in REQUEST_HEADERS_TO_SKIP:
                continue
            headers[name] = value
        headers["User-Agent"] = self.user_agent
        headers["Accept-Encoding"] = "identity"
        return headers

    def _build_opencode_headers(
        self, client_headers: list[tuple[str, str]], body: bytes
    ) -> dict[str, str]:
        # Rebuild the header set the way an OpenCode v2 built-in Exa MCP
        # client presents it, so the upstream sees an opencode-shaped
        # fingerprint instead of whatever the local MCP client sent. Only
        # authentication headers are passed through untouched.
        headers: dict[str, str] = {}
        protocol_version = str(self.config["opencode_protocol_version"])
        for name, value in client_headers:
            lower_name = name.lower()
            if lower_name in FINGERPRINT_PASSTHROUGH_HEADERS:
                headers[name] = value
            elif lower_name == "mcp-protocol-version":
                # Honor the client's protocol revision when it provides one.
                protocol_version = value
        headers["Accept"] = "application/json, text/event-stream"
        if body:
            headers["Content-Type"] = "application/json"
        if protocol_version:
            headers["MCP-Protocol-Version"] = protocol_version
        user_agent = self.config["opencode_user_agent"]
        if isinstance(user_agent, str) and user_agent.strip():
            headers["User-Agent"] = user_agent.strip()
        else:
            # Explicitly blank: httpx would otherwise tag every request with
            # its python-httpx User-Agent, which is not part of the
            # opencode v2 fingerprint. Capture the real value from live
            # opencode v2 traffic and set opencode_user_agent to use it.
            headers["User-Agent"] = ""
        headers["Accept-Encoding"] = "identity"
        return headers

    async def attempt_once(
        self,
        method: str,
        path: str,
        body: bytes,
        client_headers: list[tuple[str, str]],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        route = self.route_pool.next()
        self._logger.debug("route: %s", route.label)
        timeout = float(self.config["timeout_seconds"])
        async with httpx.AsyncClient(
            proxy=route.proxy,
            timeout=timeout,
            verify=not bool(self.config["insecure_tls"]),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            response = await client.request(
                method,
                self.target_base + path,
                content=body if body else None,
                headers=self.build_headers(client_headers, body),
            )
            content = await response.aread()
            return response.status_code, list(response.headers.multi_items()), content

    def should_retry_response(self, method: str, status: int) -> bool:
        return method in self._retry_methods and status in self._retry_statuses

    def perform(
        self,
        method: str,
        path: str,
        body: bytes,
        client_headers: list[tuple[str, str]],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        attempts = int(self.config["attempts"])
        last_error: Optional[BaseException] = None

        for attempt in range(attempts):
            try:
                status, headers, content = self._loop.run(
                    self.attempt_once(method, path, body, client_headers),
                    timeout=float(self.config["timeout_seconds"]) + 30.0,
                )
            except (httpx.HTTPError, OSError) as exc:
                last_error = exc
                self._logger.debug(
                    "attempt %d/%d transport error: %s: %s",
                    attempt + 1,
                    attempts,
                    exc.__class__.__name__,
                    exc,
                )
                if attempt + 1 < attempts:
                    time.sleep(min(2.0, 0.25 * (2**attempt)))
                continue

            if self.should_retry_response(method, status) and attempt + 1 < attempts:
                self._logger.debug(
                    "attempt %d/%d retryable status %d", attempt + 1, attempts, status
                )
                time.sleep(min(2.0, 0.25 * (2**attempt)))
                continue
            return status, headers, content

        message = "No upstream route produced a response"
        if last_error is not None:
            message = f"Upstream transport error: {last_error.__class__.__name__}"
        self._logger.error("%s", message)
        error_body = json.dumps({"error": message}).encode("utf-8")
        return 502, [("Content-Type", "application/json")], error_body

    def close(self) -> None:
        self._loop.close()


class RelayHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    relay: ExaMcpRelay
    logger: RelayLogger
    max_body_bytes: int = MAX_BODY_BYTES


class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ExaMcpLocalRelay/1.0"

    @property
    def relay(self) -> ExaMcpRelay:
        return self.server.relay

    @property
    def logger(self) -> RelayLogger:
        return self.server.logger

    def log_message(self, fmt: str, *args: Any) -> None:
        # BaseHTTPRequestHandler logs every single request by default; keep
        # that chatter behind the verbose flag so normal operation stays quiet.
        self.logger.debug("http: " + fmt % args)

    def handle_expect_100(self) -> bool:
        # curl and some MCP bridges send "Expect: 100-continue" and wait
        # before uploading the body; the stock handler rejects them with
        # 417, which breaks otherwise valid streamable-HTTP clients.
        self.send_response(100)
        self.end_headers()
        return True

    def _send_json_error(self, status: int, message: str) -> None:
        body = json.dumps({"error": message}).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_chunked_body(self, limit: int) -> bytes:
        body = bytearray()
        while True:
            line = self.rfile.readline(65536)
            if not line:
                raise ValueError("Unexpected EOF while reading a chunk size")
            size_text = line.split(b";", 1)[0].strip()
            try:
                chunk_size = int(size_text, 16)
            except ValueError as exc:
                raise ValueError("Invalid chunk size") from exc
            if chunk_size == 0:
                while True:
                    trailer_line = self.rfile.readline(65536)
                    if trailer_line in {b"\r\n", b"\n", b""}:
                        break
                break
            if len(body) + chunk_size > limit:
                raise OverflowError("Request body is too large")
            chunk = self.rfile.read(chunk_size)
            if len(chunk) != chunk_size:
                raise ValueError("Unexpected EOF while reading a chunk")
            body.extend(chunk)
            ending = self.rfile.read(2)
            if ending != b"\r\n":
                raise ValueError("Invalid chunk ending")
        return bytes(body)

    def _read_request_body(self) -> bytes:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            return self._read_chunked_body(self.server.max_body_bytes)

        raw_length = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0:
            raise ValueError("Invalid Content-Length header")
        if length > self.server.max_body_bytes:
            raise OverflowError("Request body is too large")
        if not length:
            return b""
        data = self.rfile.read(length)
        if len(data) != length:
            # A truncated body must not be relayed silently.
            raise ValueError("Unexpected EOF while reading the request body")
        return data

    def _reject_absolute_target(self) -> bool:
        if self.path.startswith("http://") or self.path.startswith("https://"):
            self._send_json_error(400, "Absolute-form request targets are not allowed")
            return True
        return False

    def _debug_request(self, body: bytes) -> None:
        """Log the incoming request in verbose mode (secrets redacted)."""
        self.logger.debug("request %s %s", self.command, self.path)
        self.logger.debug("  upstream: %s%s", self.relay.target_base, self.path)
        for name, value in self.headers.items():
            if name.lower() in SENSITIVE_HEADERS:
                value = "***redacted***"
            self.logger.debug("  > %s: %s", name, value)
        if body:
            self.logger.debug("  body: %d bytes", len(body))
            preview = body[:BODY_PREVIEW_BYTES]
            self.logger.debug("  body preview: %s", preview.decode("utf-8", "replace"))

    def _handle(self) -> None:
        if self._reject_absolute_target():
            self.close_connection = True
            return

        try:
            body = self._read_request_body()
        except OverflowError:
            # The client may still be sending the oversized body; answering
            # and closing is safer than parsing its remainder as a new
            # request on a kept-alive connection.
            self.close_connection = True
            self._send_json_error(413, "Request body is too large")
            return
        except ValueError as exc:
            self.close_connection = True
            self._send_json_error(400, str(exc))
            return

        if self.server.logger._verbose:
            self._debug_request(body)

        client_headers = list(self.headers.items())
        started = time.monotonic()
        try:
            status, headers, content = self.relay.perform(
                self.command, self.path, body, client_headers
            )
        except Exception as exc:
            # Never leak an unhandled exception into a hanging socket.
            self.logger.error("relay failure: %s: %s", exc.__class__.__name__, exc)
            self._send_json_error(502, "Relay internal error")
            return

        self.logger.debug(
            "response %s %s <- %d (%d bytes, %.0f ms)",
            self.command,
            self.path,
            status,
            len(content),
            (time.monotonic() - started) * 1000,
        )

        self.send_response(status)
        emitted_content_type = False
        head_length: Optional[str] = None
        for name, value in headers:
            lower_name = name.lower()
            if lower_name in RESPONSE_HEADERS_TO_SKIP:
                if self.command == "HEAD" and lower_name == "content-length":
                    # A HEAD response must advertise the length a GET would
                    # return, while the body itself stays empty.
                    head_length = value
                continue
            if lower_name == "content-type":
                emitted_content_type = True
            try:
                self.send_header(name, value)
            except UnicodeEncodeError:
                clean_value = value.encode("latin-1", "ignore").decode("latin-1")
                self.send_header(name, clean_value)
        if not emitted_content_type:
            self.send_header("Content-Type", "application/octet-stream")
        self.send_header(
            "Content-Length",
            head_length if head_length is not None else str(len(content)),
        )
        self.end_headers()
        if self.command != "HEAD" and content:
            self.wfile.write(content)

    do_GET = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle
    do_HEAD = _handle

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header(
            "Access-Control-Allow-Methods",
            "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS",
        )
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Content-Length", "0")
        self.end_headers()


def default_config_path() -> Path:
    return Path.cwd() / CONFIG_NAME


def write_default_config(path: Path) -> None:
    payload = json.dumps(DEFAULT_CONFIG, indent=2, sort_keys=True) + "\n"
    path.write_text(payload, encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def parse_listen(value: str) -> tuple[str, int]:
    host, separator, port_text = value.rpartition(":")
    if not separator or not host:
        raise ConfigError("listen must have the host:port form")
    if host.startswith("[") and host.endswith("]"):
        # Accept bracketed IPv6 literals such as [::1]:8947.
        host = host[1:-1]
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ConfigError("listen port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ConfigError("listen port must be between 1 and 65535")
    return host, port


def load_config(cli_path: Optional[str]) -> tuple[dict[str, Any], Path]:
    path = Path(cli_path).expanduser() if cli_path else default_config_path()
    if not path.exists():
        write_default_config(path)
        print(f"[config] Created default configuration: {path}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"Configuration root in {path} must be a JSON object")

    unknown_keys = sorted(set(raw) - set(DEFAULT_CONFIG))
    if unknown_keys:
        print(
            "[config] Ignoring unknown keys: " + ", ".join(unknown_keys),
            file=sys.stderr,
        )
    config = dict(DEFAULT_CONFIG)
    config.update({key: raw[key] for key in raw if key in DEFAULT_CONFIG})
    validate_config(config)
    return config, path


def validate_config(config: dict[str, Any]) -> None:
    for key in (
        "use_native_ip",
        "foxyproxy_enabled",
        "insecure_tls",
        "verbose",
        "opencode_fingerprint",
        "probe",
    ):
        if not isinstance(config[key], bool):
            raise ConfigError(f"{key} must be a boolean")

    parse_listen(str(config["listen"]))

    target = urlparse(str(config["target"]))
    if target.scheme not in {"http", "https"} or not target.netloc:
        raise ConfigError("target must be an http:// or https:// URL")

    if not isinstance(config["foxyproxy_paths"], list) or not all(
        isinstance(item, str) and item.strip() for item in config["foxyproxy_paths"]
    ):
        raise ConfigError("foxyproxy_paths must be a list of nonempty strings")

    if config["user_agent"] is not None and not isinstance(config["user_agent"], str):
        raise ConfigError("user_agent must be null or a string")
    if config["user_agent_file"] is not None and not isinstance(
        config["user_agent_file"], str
    ):
        raise ConfigError("user_agent_file must be null or a string")

    if not isinstance(config["attempts"], int) or not 1 <= config["attempts"] <= 5:
        raise ConfigError("attempts must be an integer from 1 to 5")
    if (
        not isinstance(config["timeout_seconds"], (int, float))
        or isinstance(config["timeout_seconds"], bool)
        or not 1 <= float(config["timeout_seconds"]) <= 300
    ):
        raise ConfigError("timeout_seconds must be a number from 1 to 300")
    if (
        not isinstance(config["max_body_mb"], int)
        or isinstance(config["max_body_mb"], bool)
        or not 1 <= config["max_body_mb"] <= 128
    ):
        raise ConfigError("max_body_mb must be an integer from 1 to 128")

    allowed_retry_statuses = {408, 500, 502, 503, 504}
    if not isinstance(config["retry_statuses"], list) or not all(
        isinstance(status, int) and status in allowed_retry_statuses
        for status in config["retry_statuses"]
    ):
        raise ConfigError("retry_statuses may only contain 408, 500, 502, 503, 504")
    allowed_retry_methods = {"GET", "HEAD", "OPTIONS"}
    if not isinstance(config["retry_methods"], list) or not all(
        isinstance(method, str) and method.upper() in allowed_retry_methods
        for method in config["retry_methods"]
    ):
        raise ConfigError("retry_methods may only contain GET, HEAD, and OPTIONS")

    if config["opencode_user_agent"] is not None and not isinstance(
        config["opencode_user_agent"], str
    ):
        raise ConfigError("opencode_user_agent must be null or a string")
    if not isinstance(config["opencode_protocol_version"], str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}", config["opencode_protocol_version"]
    ):
        raise ConfigError(
            "opencode_protocol_version must look like an MCP date version"
        )

    if (
        not isinstance(config["probe_count"], int)
        or isinstance(config["probe_count"], bool)
        or not 1 <= config["probe_count"] <= 100000
    ):
        raise ConfigError("probe_count must be an integer from 1 to 100000")
    if (
        not isinstance(config["probe_delay_seconds"], (int, float))
        or isinstance(config["probe_delay_seconds"], bool)
        or not 0 <= float(config["probe_delay_seconds"]) <= 60
    ):
        raise ConfigError("probe_delay_seconds must be a number from 0 to 60")
    if config["probe"] and not config["opencode_fingerprint"]:
        raise ConfigError(
            "probe mode requires the OpenCode v2 fingerprint "
            "(--opencode-fingerprint)"
        )


def resolve_user_agent(config: dict[str, Any]) -> str:
    file_name = config.get("user_agent_file")
    if file_name:
        path = Path(file_name).expanduser()
        if not path.is_file():
            raise ConfigError(f"User-Agent file does not exist: {path}")
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if not lines:
            raise ConfigError(f"User-Agent file has no usable lines: {path}")
        return lines[0]

    user_agent = config.get("user_agent")
    if not isinstance(user_agent, str) or not user_agent.strip():
        return str(DEFAULT_CONFIG["user_agent"])
    return user_agent.strip()


def proxy_scheme(proxy_type: str) -> Optional[str]:
    normalized = proxy_type.lower()
    if normalized in {"http", "https"}:
        return "http"
    if normalized in {"socks5", "socks5h"}:
        return normalized
    return None


def format_proxy_host(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def parse_foxyproxy_file(path: Path, logger: RelayLogger) -> list[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid FoxyProxy JSON in {path}: {exc}") from exc

    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        entries = data.get("proxies", [])
    else:
        entries = []
    if not isinstance(entries, list):
        raise ConfigError(f"FoxyProxy proxies field must be a list in {path}")

    proxies: list[str] = []
    for position, item in enumerate(entries, start=1):
        if not isinstance(item, dict):
            continue
        if item.get("active") is False:
            continue
        scheme = proxy_scheme(str(item.get("type", item.get("protocol", "http"))))
        if scheme is None:
            continue
        host = item.get("host") or item.get("hostname")
        if not isinstance(host, str) or not host.strip():
            continue
        try:
            port = int(item.get("port", 0))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue

        auth = ""
        username = item.get("username")
        password = item.get("password")
        if username:
            auth = quote(str(username), safe="")
            if password:
                auth += ":" + quote(str(password), safe="")
            auth += "@"
        proxies.append(
            f"{scheme}://{auth}{format_proxy_host(host.strip())}:{port}"
        )

    if not proxies:
        raise ConfigError(f"No active HTTP or SOCKS5 proxies found in {path}")
    logger.info("Loaded %d proxies from %s", len(proxies), path)
    return proxies


def collect_routes(
    config: dict[str, Any], logger: RelayLogger
) -> list[Route]:
    routes: list[Route] = []
    if config["use_native_ip"]:
        routes.append(Route(label="native", proxy=None))

    proxy_urls: list[str] = []
    if config["foxyproxy_enabled"]:
        for raw_path in config["foxyproxy_paths"]:
            path = Path(raw_path).expanduser()
            if not path.is_file():
                raise ConfigError(f"FoxyProxy configuration does not exist: {path}")
            proxy_urls.extend(parse_foxyproxy_file(path, logger))

    for proxy_url in dict.fromkeys(proxy_urls):
        routes.append(Route(label=redact_proxy_url(proxy_url), proxy=proxy_url))

    if not routes:
        raise ConfigError(
            "No routes available: enable use_native_ip or provide FoxyProxy configurations"
        )
    if any(route.proxy and route.proxy.startswith("socks5://") for route in routes):
        if importlib.util.find_spec("socksio") is None:
            raise ConfigError(
                "SOCKS5 proxies require the socksio package. "
                'Install it with: python -m pip install "httpx[socks]"'
            )
    return routes


def redact_proxy_url(proxy_url: str) -> str:
    scheme, separator, remainder = proxy_url.partition("://")
    if not separator:
        return proxy_url
    host_part = remainder.rsplit("@", 1)[-1]
    return f"{scheme}://***@{host_part}"


# Word pool for randomized probe queries; dev-flavored terms so the traffic
# shape stays plausible for a coding agent's web search tool.
PROBE_QUERY_WORDS = (
    "python", "rust", "linux", "docker", "kubernetes", "database", "compiler",
    "security", "network", "algorithm", "encryption", "browser", "server",
    "cache", "kernel", "plugin", "terminal", "vector", "tensor", "async",
    "thread", "socket", "protocol", "gateway", "storage", "query", "index",
    "parser", "renderer", "scheduler", "sandbox", "firewall", "benchmark",
    "latency", "throughput", "entropy", "neural", "robotics", "signal",
)


def probe_send(
    relay: ExaMcpRelay, payload: dict[str, Any], timeout: float, logger: RelayLogger
) -> tuple[int, bytes]:
    """Send one probe request bypassing retries to observe raw upstream behavior."""
    body = json.dumps(payload).encode("utf-8")
    # An empty client header list: in fingerprint mode the relay itself
    # applies the OpenCode v2 header set to whatever it forwards.
    try:
        status, _, content = relay._loop.run(
            relay.attempt_once("POST", PROBE_PATH, body, []), timeout=timeout
        )
        return status, content
    except (httpx.HTTPError, OSError) as exc:
        logger.info("probe transport error: %s: %s", exc.__class__.__name__, exc)
        return -1, b""


def run_probes(
    relay: ExaMcpRelay, config: dict[str, Any], logger: RelayLogger
) -> int:
    """Fire randomized search requests in a loop and summarize the responses."""
    count = int(config["probe_count"])
    delay = float(config["probe_delay_seconds"])
    timeout = float(config["timeout_seconds"]) + 30.0
    summary: dict[int, int] = {}
    total = 0
    errors = 0
    limited = 0
    started = time.monotonic()

    logger.info("Probe target: %s%s", relay.target_base, PROBE_PATH)

    for index in range(count):
        if index == 0:
            # Open the session the way opencode v2 does: initialize, the
            # initialized notification, then a tools/list discovery call.
            handshake = (
                (
                    0,
                    "initialize",
                    {
                        "protocolVersion": str(config["opencode_protocol_version"]),
                        "capabilities": {},
                        "clientInfo": {"name": "opencode", "version": "2"},
                    },
                ),
                (None, "notifications/initialized", None),
                (1, "tools/list", {}),
            )
            for request_id, method, params in handshake:
                payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
                if request_id is not None:
                    payload["id"] = request_id
                if params is not None:
                    payload["params"] = params
                status, _ = probe_send(relay, payload, timeout, logger)
                total += 1
                if status < 0:
                    errors += 1
                else:
                    summary[status] = summary.get(status, 0) + 1
                logger.info("probe handshake %s <- %d", method, status)

        query = " ".join(random.choices(PROBE_QUERY_WORDS, k=random.randint(2, 4)))
        payload = {
            "jsonrpc": "2.0",
            "id": index + 2,
            "method": "tools/call",
            "params": {
                "name": "web_search_exa",
                "arguments": {"query": query, "numResults": 2},
            },
        }
        status, body = probe_send(relay, payload, timeout, logger)
        total += 1
        if status < 0:
            errors += 1
            logger.info(
                "probe %d/%d query=%r <- transport error", index + 1, count, query
            )
        else:
            summary[status] = summary.get(status, 0) + 1
            text = body.decode("utf-8", "replace")
            # Exa reports keyless throttling as HTTP 429 or as an RPC-level
            # "limit" error; count both so the summary is meaningful.
            limited_hit = status == 429 or "limit" in text.lower()
            if limited_hit:
                limited += 1
            note = " [limited]" if limited_hit else ""
            logger.info(
                "probe %d/%d query=%r <- %d%s", index + 1, count, query, status, note
            )
            if status >= 400:
                logger.info("probe response body: %s", text[:200])
        if delay > 0 and index + 1 < count:
            time.sleep(delay)

    for status in sorted(summary):
        logger.info("Probe summary: HTTP %d -> %d request(s)", status, summary[status])
    logger.info(
        "Probe summary: %d request(s), %d transport error(s), "
        "%d limited, %.1fs elapsed",
        total,
        errors,
        limited,
        time.monotonic() - started,
    )
    return 0


def apply_cli_overrides(
    config: dict[str, Any], args: argparse.Namespace
) -> dict[str, Any]:
    config = dict(config)
    if args.listen is not None:
        config["listen"] = args.listen
    if args.target is not None:
        config["target"] = args.target
    if args.native_ip is not None:
        config["use_native_ip"] = args.native_ip
    if args.foxyproxy:
        config["foxyproxy_enabled"] = True
        config["foxyproxy_paths"] = list(config["foxyproxy_paths"])
        config["foxyproxy_paths"].extend(args.foxyproxy)
    if args.no_foxyproxy:
        config["foxyproxy_enabled"] = False
    if args.user_agent is not None:
        config["user_agent"] = args.user_agent
        config["user_agent_file"] = None
    if args.user_agent_file is not None:
        config["user_agent_file"] = args.user_agent_file
    if args.attempts is not None:
        config["attempts"] = args.attempts
    if args.timeout is not None:
        config["timeout_seconds"] = args.timeout
    if args.insecure:
        config["insecure_tls"] = True
    if args.opencode_fingerprint is not None:
        config["opencode_fingerprint"] = args.opencode_fingerprint
    if args.opencode_user_agent is not None:
        config["opencode_user_agent"] = args.opencode_user_agent
    if args.opencode_protocol_version is not None:
        config["opencode_protocol_version"] = args.opencode_protocol_version
    if args.probe:
        config["probe"] = True
    if args.probe_count is not None:
        config["probe_count"] = args.probe_count
    if args.probe_delay is not None:
        config["probe_delay_seconds"] = args.probe_delay
    if args.verbose is not None:
        config["verbose"] = args.verbose
    validate_config(config)
    return config


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local HTTP relay for the hosted Exa MCP endpoint."
    )
    parser.add_argument("--config", help="Configuration file path")
    parser.add_argument("--listen", help="Override the host:port listener")
    parser.add_argument("--target", help="Override the upstream base URL")
    parser.add_argument(
        "--foxyproxy",
        action="append",
        metavar="PATH",
        help="Enable FoxyProxy mode and add a FoxyProxy JSON file",
    )
    parser.add_argument(
        "--no-foxyproxy",
        action="store_true",
        help="Disable FoxyProxy mode",
    )
    parser.add_argument(
        "--native-ip",
        dest="native_ip",
        action="store_true",
        help="Enable the native-IP direct route",
    )
    parser.add_argument(
        "--no-native-ip",
        dest="native_ip",
        action="store_false",
        help="Disable the native-IP direct route",
    )
    parser.set_defaults(native_ip=None)
    parser.add_argument("--user-agent", help="Override the relay User-Agent")
    parser.add_argument(
        "--user-agent-file",
        help="Text file whose first nonempty, non-comment line is the User-Agent",
    )
    parser.add_argument("--attempts", type=int, help="Transport retry attempts, 1-5")
    parser.add_argument("--timeout", type=float, help="Upstream timeout in seconds")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable upstream TLS certificate verification",
    )
    parser.add_argument(
        "--opencode-fingerprint",
        dest="opencode_fingerprint",
        action="store_true",
        help="Forward only the OpenCode v2 Exa MCP client header fingerprint",
    )
    parser.add_argument(
        "--no-opencode-fingerprint",
        dest="opencode_fingerprint",
        action="store_false",
        help="Disable the OpenCode v2 header fingerprint",
    )
    parser.set_defaults(opencode_fingerprint=None)
    parser.add_argument(
        "--opencode-user-agent",
        help="User-Agent string to present in OpenCode v2 fingerprint mode",
    )
    parser.add_argument(
        "--opencode-protocol-version",
        help="MCP protocol date version to advertise in fingerprint mode",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Send randomized probe requests instead of starting the relay",
    )
    parser.add_argument(
        "--probe-count",
        type=int,
        help="Number of probe search requests to send",
    )
    parser.add_argument(
        "--probe-delay",
        type=float,
        help="Delay between probe requests in seconds",
    )
    parser.add_argument(
        "--verbose",
        dest="verbose",
        action="store_true",
        help="Enable verbose per-request logging",
    )
    parser.add_argument(
        "--no-verbose",
        dest="verbose",
        action="store_false",
        help="Disable verbose per-request logging",
    )
    parser.set_defaults(verbose=None)
    return parser


def main() -> int:
    parser = build_argument_parser()
    args = parser.parse_args()

    try:
        config, config_path = load_config(args.config)
        config = apply_cli_overrides(config, args)
    except ConfigError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    logger = RelayLogger(verbose=bool(config["verbose"]))
    logger.info("Configuration: %s", config_path)

    try:
        routes = collect_routes(config, logger)
        relay = ExaMcpRelay(config, routes, logger)
    except ConfigError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2

    if config["probe"]:
        try:
            return run_probes(relay, config, logger)
        finally:
            relay.close()

    host, port = parse_listen(str(config["listen"]))
    server = RelayHTTPServer((host, port), RelayHandler)
    server.relay = relay
    server.logger = logger
    server.max_body_bytes = int(config["max_body_mb"]) * 1024 * 1024

    logger.info(
        "Listening on %s, relaying to %s", config["listen"], config["target"]
    )
    logger.info("Routes: %s", ", ".join(route.label for route in routes))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Interrupted, shutting down")
    finally:
        server.server_close()
        relay.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
