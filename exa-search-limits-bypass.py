#!/usr/bin/env python3
"""A local, policy-compliant relay for the hosted Exa MCP endpoint.

v1.4, this revision:
  * Probe stop fixed on two levels. (1) The TUI hotkeys now normalize
    Cyrillic keystrokes through the physical-key RU->EN layout map, so
    [S]/[P]/[Q]/... work with a Russian keyboard layout active - pressing
    the physical S key in a RU layout produced "ы" and silently matched
    nothing. (2) All probe sleeps are interruptible: the stop event is
    passed into run_probes and probe_delay sleeps use Event.wait(), so
    [S] now stops the probe within the current request instead of waiting
    out the configured delay; the stop flag is also honored right after
    the handshake, which previously fired one extra search request.
  * 403 diagnosis split into the three real upstream cases, each with its
    own fix (Exa docs troubleshooting, checked 2026-12-25):
      - Cloudflare HTML block page ("Attention Required!") -> the egress IP
        is WAF-blocked; fix is another IPv4 exit (auto-failover to foxyproxy
        routes, see below) - no header can cure an IP block.
      - Keyless 403 on an IPv6 / proxied path -> Exa documents that keyless
        access REQUIRES a direct IPv4 connection, so the new
        force_ip_family option (default "ipv4") binds upstream sockets to a
        local IPv4 address via a per-route httpx.AsyncHTTPTransport with
        local_address; set "any"/"ipv6" only when relaying with an API key
        or OAuth, where IPv6 is allowed.
      - JSON 401/403 from Exa's own auth gate -> attach a key with the new
        exa_api_key option (x-api-key is injected on requests that carry no
        client auth) or use ?login OAuth.
  * Automatic route failover: once a route answers with a Cloudflare block
    page, or with a keyless JSON 401/403, it is marked blocked and removed
    from rotation (auto_failover, default on). With native + foxyproxy
    routes configured the relay silently fails over to the proxy exits; it
    warns once per route and once when every route is dead.
  * Persistent per-route httpx.AsyncHTTPTransport/AsyncClient pool with
    connection keep-alive, replacing one AsyncClient per request; clients
    are created on the shared event-loop thread, pruned when the foxyproxy
    toggle rebuilds routes, and closed on shutdown. The IPv4 binding
    lives on the transport, so forcing the family no longer needs a client
    rebuild per request.
  * Honest fingerprint limits documented in help: header mimicry cannot
    change the TLS/JA3 fingerprint of python-httpx, and an IP-block is an
    IP-block; [C] mode only helps where the gate is header-based.
  * Free-tier facts re-verified against exa-labs/exa-mcp-server api/mcp.ts
    on main (2026-12-25): RATE_LIMIT_QPS defaults to 2, RATE_LIMIT_DAILY
    to 50, limiting applies ONLY to tools/call, auth priority is
    x-api-key > Authorization Bearer (JWT OAuth or plain key) > ?exaApiKey=,
    and 401 carries a WWW-Authenticate OAuth challenge. Endpoint path /mcp
    confirmed against exa.ai/docs/get-started/exa-mcp (2026-12-25).
  * OpenCode v2 User-Agent re-verified against jasonxu114514/opencode2api
    v1.5.2 internal/httpx/client.go (2026-12-25): "opencode/latest/2.1.1/cli",
    shape "opencode/<channel>/<version>/<name>"; upstream accepts a range
    of versions and does not validate the number.
  * Misc: fallback UA in fingerprint mode is the verified OpenCode UA
    instead of an empty header (empty let httpx tag python-httpx); broken
    pipes / connection resets on the downstream write are swallowed;
    RelayLogger exposes a verbose property so the handler stops poking a
    private attribute; the TUI panel shows API-key state and the count
    of blocked routes.

v1.3, previous revision:
  * Diagnosed 403s: the hosted endpoint is fronted by a Cloudflare WAF that
    blocks datacenter/hosting egress ranges BEFORE any auth or MCP logic,
    and keyless access requires a direct IPv4 path. The relay detected the
    block page, classified probe answers (ok/limited/blocked/auth/error),
    showed a "blocked" counter in the panel and printed a one-shot
    remediation hint (foxyproxy exit / x-api-key / OAuth).
  * Probes always present the OpenCode v2 client header set.
  * TUI panel corruption fixed: clipping is terminal-cell aware (emoji are
    two cells) and always reserves one column.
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
import shutil
import socket
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional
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

RELAY_VERSION = "1.4"
CONFIG_NAME = "exa-proxy.config.json"
MAX_BODY_BYTES = 32 * 1024 * 1024

# Headers that must survive fingerprint mode so authenticated flows keep
# working; everything else the local client sent is dropped.
FINGERPRINT_PASSTHROUGH_HEADERS = {"authorization", "x-api-key"}

# Latest MCP protocol revision this relay knows about; used as the
# MCP-Protocol-Version header default in fingerprint modes.
DEFAULT_OPENCODE_PROTOCOL_VERSION = "2025-11-25"

# OpenCode 2.x client User-Agent, in the "opencode/<channel>/<version>/<name>"
# shape the v2 client presents. Verified against jasonxu114514/opencode2api
# v1.5.2 internal/httpx/client.go (2026-12-25); upstream accepts a range of
# releases and does not validate the version number.
OPENCODE_V2_USER_AGENT = "opencode/latest/2.1.1/cli"

# Default User-Agent rotation list. Every request takes the next entry
# (round-robin) instead of one fixed User-Agent. Browser versions are the
# December 2026 stable releases (Chrome 160, Firefox 161).
DEFAULT_USER_AGENTS: list[str] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0",
    OPENCODE_V2_USER_AGENT,
]

# Default probe count: matches the keyless free allowance defaults of the
# hosted endpoint. Verified against exa-labs/exa-mcp-server api/mcp.ts on
# main (2026-12-25): RATE_LIMIT_QPS defaults to 2 and RATE_LIMIT_DAILY to
# 50, and limiting applies ONLY to tools/call — initialize,
# notifications/initialized and tools/list are free. Override with
# --probe-count if Exa changes the published defaults.
DEFAULT_PROBE_COUNT = 50

# Fixed upstream path used by the hosted Exa MCP streamable HTTP endpoint.
# Confirmed against exa.ai/docs/get-started/exa-mcp (2026-12-25).
PROBE_PATH = "/mcp"

# Exa documents (docs troubleshooting, 2026-12-25) that keyless access
# requires an IPv4 connection made directly to mcp.exa.ai; keyless requests
# from IPv6 or a proxied path are refused. Defaulting the relay to IPv4
# makes the documented requirement the default behavior; switch to "any"
# or "ipv6" when relaying with an API key or OAuth, which work over IPv6.
FORCE_IP_FAMILY_CHOICES = ("any", "ipv4", "ipv6")

DEFAULT_CONFIG: dict[str, Any] = {
    "listen": "127.0.0.1:8947",
    "target": "https://mcp.exa.ai",
    "use_native_ip": True,
    "foxyproxy_enabled": False,
    "foxyproxy_paths": [],
    "user_agent": "exa-mcp-local-relay/1.0",
    "user_agent_file": None,
    "user_agents": DEFAULT_USER_AGENTS,
    "attempts": 2,
    "timeout_seconds": 30.0,
    "insecure_tls": False,
    "max_body_mb": 32,
    "retry_statuses": [500, 502, 503, 504],
    "retry_methods": ["GET", "HEAD", "OPTIONS"],
    "opencode_fingerprint": False,
    "cloudflare_fingerprint": False,
    "opencode_user_agent": None,
    "opencode_protocol_version": DEFAULT_OPENCODE_PROTOCOL_VERSION,
    "exa_api_key": None,
    "force_ip_family": "ipv4",
    "auto_failover": True,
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


def is_cloudflare_block_page(content: bytes) -> bool:
    """Recognize a Cloudflare WAF interstitial ("Attention Required!" page).

    Exa fronts mcp.exa.ai with Cloudflare, and hosting/datacenter egress
    ranges are blocked before any MCP or API logic runs — the block is
    byte-identical with a valid API key or a browser User-Agent, so a 403
    whose body is this HTML page means the request never reached Exa at all.
    """
    head = content[:4096].lower().lstrip()
    return head.startswith(b"<!doctype html") and b"cloudflare" in head


def discover_local_address(family_name: str) -> Optional[str]:
    """Pick a local address of the requested family for socket binding.

    A UDP "connect" to a public address of the family makes the kernel
    choose the source address it would use for real traffic, without
    sending any packets. Binding upstream sockets to that address pins the
    whole connection (including happy-eyeballs resolution) to the family,
    which is what force_ip_family relies on. Returns None when the machine
    has no usable address of that family.
    """
    family = {"ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}[family_name]
    probe_host = "8.8.8.8" if family == socket.AF_INET else "2001:4860:4860::8888"
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect((probe_host, 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


# Panel texts. [L] cycles the language; every label is looked up live, so a
# language switch repaints the panel in the new language.
TUI_LABELS: dict[str, dict[str, str]] = {
    "en": {
        "running": "🟢 running",
        "stopped": "⛔ stopped",
        "on": "on",
        "off": "off",
        "probe_idle": "idle (press P to start)",
        "probe_running": (
            "running {done}/{total} · limited {limited} · blocked {blocked} · "
            "errors {errors} · last {last} · {elapsed:.0f}s (press S to stop)"
        ),
        "probe_done": (
            "done {done} req · limited {limited} · blocked {blocked} · "
            "errors {errors} · {elapsed:.0f}s (press P to restart)"
        ),
        "routes_native": "native (direct requests from your own IP, no proxy)",
        "routes_native_and": " + {n} foxyproxy",
        "routes_proxies": "{n} foxyproxy",
        "routes_none": "no routes",
        "routes_blocked": "{n} blocked",
        "foxyproxy_count": "{n} proxies",
        "keys": (
            "⌨ [F] fingerprint  [C] cloudflare  [X] foxyproxy  [V] verbose  "
            "[P] probe  [S] stop  [L] language  [H] help  [Q] quit"
        ),
    },
    "ru": {
        "running": "🟢 работает",
        "stopped": "⛔ остановлен",
        "on": "вкл",
        "off": "выкл",
        "probe_idle": "простаивает (нажмите P для запуска)",
        "probe_running": (
            "идёт {done}/{total} · лимит {limited} · блок {blocked} · "
            "ошибки {errors} · последний {last} · {elapsed:.0f}с (S — остановить)"
        ),
        "probe_done": (
            "готово: {done} запр. · лимит {limited} · блок {blocked} · "
            "ошибки {errors} · {elapsed:.0f}с (P — запустить снова)"
        ),
        "routes_native": "native (запросы напрямую с вашего IP, без прокси)",
        "routes_native_and": " + {n} foxyproxy",
        "routes_proxies": "{n} foxyproxy",
        "routes_none": "нет маршрутов",
        "routes_blocked": "{n} блок.",
        "foxyproxy_count": "{n} прокси",
        "keys": (
            "⌨ [F] fingerprint  [C] cloudflare  [X] foxyproxy  [V] verbose  "
            "[P] probe  [S] стоп  [L] язык  [H] помощь  [Q] выход"
        ),
    },
}

TUI_HELP: dict[str, list[str]] = {
    "en": [
        "ℹ HELP — press H to hide (hotkeys work in EN and RU layouts)",
        "  native       Requests leave directly from your own IP; no proxy is used.",
        "  fingerprint  Only the OpenCode v2 client header set is sent upstream;",
        "               your Authorization / x-api-key still pass through.",
        "  cloudflare   Browser-shaped headers (Chrome sec-ch-ua / Sec-Fetch plus a",
        "               rotated User-Agent). Header mimicry cannot change the TLS",
        "               fingerprint of python-httpx, and an IP block stays an IP block.",
        "  foxyproxy    Routes are rebuilt live from the FoxyProxy JSON files listed",
        "               in foxyproxy_paths; [X] toggles them without a restart.",
        "  user_agents  Every request takes the next User-Agent from the config list",
        "               (round-robin) instead of one fixed OpenCode v2 User-Agent.",
        "  force_ip_family  Bind upstream sockets to a family: keyless access is",
        "               documented to require a direct IPv4 path, so the default is",
        "               \"ipv4\"; \"any\"/\"ipv6\" suit API-key or OAuth relaying.",
        "  exa_api_key  Injected as x-api-key on requests carrying no client auth;",
        "               cures JSON 401/403 auth-gate answers and raises your limits.",
        "  auto_failover  Routes answering with a Cloudflare block page (or a keyless",
        "               JSON 401/403) are dropped from rotation automatically.",
        "  probe        Randomized keyless web_search_exa calls against the free tier",
        "               (defaults in api/mcp.ts: 50/day, 2 QPS; only tools/call",
        "               counts). Probes always send the OpenCode v2 header set.",
        "  blocked      403 + Cloudflare HTML page = this egress IP is WAF-blocked;",
        "               JSON 401/403 = Exa auth gate; keyless 403 on IPv6 = wrong",
        "               family. Fix: [X] foxyproxy exit, force_ip_family=ipv4, or",
        "               exa_api_key / OAuth (?login).",
        "  verbose      Per-request logging above the panel (secrets redacted).",
    ],
    "ru": [
        "ℹ ПОМОЩЬ — нажмите H, чтобы скрыть (клавиши работают в EN и RU раскладках)",
        "  native       Запросы уходят напрямую с вашего IP, прокси не используется.",
        "  fingerprint  Наверх отправляется только набор заголовков клиента OpenCode v2;",
        "               ваши Authorization / x-api-key по-прежнему проходят.",
        "  cloudflare   Заголовки настоящего браузера (Chrome sec-ch-ua / Sec-Fetch и",
        "               ротируемый User-Agent). Мимикрия заголовков не меняет TLS-",
        "               отпечаток python-httpx, а блок по IP не лечится заголовками.",
        "  foxyproxy    Маршруты перестраиваются на лету из JSON-файлов FoxyProxy,",
        "               указанных в foxyproxy_paths; [X] переключает их без перезапуска.",
        "  user_agents  Каждый запрос берёт следующий User-Agent из списка в конфиге",
        "               (по кругу) вместо одного фиксированного User-Agent OpenCode v2.",
        "  force_ip_family  Привязка сокетов к семейству: keyless-доступ по документации",
        "               требует прямого IPv4-пути, поэтому умолчание \"ipv4\"; \"any\"/",
        "               \"ipv6\" подходят для ретрансляции с API-ключом или OAuth.",
        "  exa_api_key  Подставляется как x-api-key в запросы без клиентской авторизации;",
        "               лечит JSON 401/403 и поднимает ваши лимиты.",
        "  auto_failover  Маршруты с Cloudflare block page (или keyless JSON 401/403)",
        "               автоматически выводятся из ротации.",
        "  probe        Случайные keyless-вызовы web_search_exa для проверки free tier",
        "               (дефолты api/mcp.ts: 50/сутки, 2 QPS; лимитируется только",
        "               tools/call). Всегда отправляют набор заголовков OpenCode v2.",
        "  blocked      403 + HTML-страница Cloudflare = WAF-блок этого IP;",
        "               JSON 401/403 = auth-гейт Exa; keyless 403 по IPv6 = неверное",
        "               семейство. Лечение: [X] foxyproxy, force_ip_family=ipv4,",
        "               exa_api_key / OAuth (?login).",
        "  verbose      Построчное логирование запросов над панелью (секреты скрыты).",
    ],
}

# Physical-key map for Russian keyboard layouts: pressing the key labelled
# S on a QWERTY keyboard with a RU layout active produces "ы". Without this
# map every hotkey silently did nothing under a RU layout (the reported
# "S does not stop the probe" bug). Applied before any hotkey comparison.
RU_LAYOUT_KEY_MAP = {
    "й": "q", "ц": "w", "у": "e", "к": "r", "е": "t", "н": "y", "г": "u",
    "ш": "i", "щ": "o", "з": "p", "ф": "a", "ы": "s", "в": "d", "а": "f",
    "п": "g", "р": "h", "о": "j", "л": "k", "д": "l", "я": "z", "ч": "x",
    "с": "c", "м": "v", "и": "b", "т": "n", "ь": "m",
}


def normalize_hotkey(key: str) -> str:
    """Map a Cyrillic-layout keystroke to the Latin key at the same position."""
    return RU_LAYOUT_KEY_MAP.get(key, key)


class ConfigError(Exception):
    """Raised when the JSON configuration is invalid."""


class RelayLogger:
    """Minimal logger with a verbose mode and an optional TUI sink.

    Without a TUI attached, lines go to stderr exactly as before. With a TUI
    attached, each line is written above the live panel, which is then
    redrawn in place; nothing prints a second copy of the panel.
    """

    def __init__(self, verbose: bool) -> None:
        self._verbose = verbose
        self._tui: Optional["PanelTui"] = None

    @property
    def verbose(self) -> bool:
        return self._verbose

    def attach_tui(self, tui: "PanelTui") -> None:
        self._tui = tui

    def detach_tui(self) -> None:
        self._tui = None

    def set_verbose(self, verbose: bool) -> None:
        self._verbose = verbose

    def _emit(self, level: str, message: str) -> None:
        line = "[%s] %-5s %s" % (time.strftime("%H:%M:%S"), level, message)
        if self._tui is not None:
            self._tui.log_line(line)
        else:
            sys.stderr.write(line + "\n")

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

    def submit(self, coro: Any) -> None:
        """Fire-and-forget: schedule a coroutine without waiting for it."""
        asyncio.run_coroutine_threadsafe(coro, self._loop)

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
    """Round-robin route selection with automatic failover.

    Routes that the upstream provably refuses (Cloudflare HTML block page,
    or a keyless JSON 401/403) are marked blocked and skipped. When every
    route is blocked the pool falls back to cycling all of them: there is
    nothing better left, and the caller keeps receiving fresh evidence.
    """

    def __init__(self, routes: list[Route]) -> None:
        if not routes:
            raise ConfigError("At least one route must be configured")
        self._routes = list(routes)
        self._index = 0
        self._blocked: set[str] = set()
        self._lock = threading.Lock()

    def next(self) -> Route:
        with self._lock:
            active = [r for r in self._routes if r.label not in self._blocked]
            pool = active if active else self._routes
            route = pool[self._index % len(pool)]
            self._index = (self._index + 1) % len(pool)
            return route

    def mark_blocked(self, label: str) -> bool:
        """Mark a route blocked; True when this call changed the state."""
        with self._lock:
            if label in self._blocked:
                return False
            self._blocked.add(label)
            return True

    @property
    def blocked_labels(self) -> list[str]:
        with self._lock:
            return sorted(self._blocked)

    @property
    def routes(self) -> list[Route]:
        with self._lock:
            return list(self._routes)


class UserAgentRotator:
    """Thread-safe round-robin over the configured User-Agent list.

    Every forwarded request takes the next entry, so consecutive requests do
    not share one User-Agent fingerprint. An empty list disables rotation;
    callers then fall back to their mode-specific static User-Agent.
    """

    def __init__(self, user_agents: list[str]) -> None:
        self._agents = [ua.strip() for ua in user_agents if isinstance(ua, str) and ua.strip()]
        self._index = 0
        self._lock = threading.Lock()

    def next(self) -> Optional[str]:
        if not self._agents:
            return None
        with self._lock:
            agent = self._agents[self._index]
            self._index = (self._index + 1) % len(self._agents)
            return agent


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
        self.ua_rotator = UserAgentRotator(list(config["user_agents"]))
        self._logger = logger
        self._loop = SharedEventLoop()
        # Per-route blocked diagnostics: one warning per route, plus one
        # when the pool runs out of unblocked routes.
        self._blocked_reported: set[str] = set()
        self._all_blocked_reported = False
        # Persistent upstream clients, keyed by (route label, bind family).
        # Only ever touched from the event-loop thread.
        self._clients: dict[tuple[str, str], httpx.AsyncClient] = {}
        # Source address for the forced IP family; None binds any family.
        family = str(config["force_ip_family"])
        self._local_address: Optional[str] = None
        if family != "any":
            self._local_address = discover_local_address(family)
            if self._local_address is None:
                logger.warning(
                    "force_ip_family=%s but no usable local %s address was "
                    "found; upstream sockets will use any family",
                    family,
                    family,
                )
            else:
                logger.info(
                    "Upstream sockets bound to local %s address %s",
                    family,
                    self._local_address,
                )
        # Precompute retry policy once instead of rebuilding sets per request.
        self._retry_statuses = set(config["retry_statuses"])
        self._retry_methods = set(config["retry_methods"])

    def set_routes(self, routes: list[Route]) -> None:
        """Swap the route pool atomically (used by the FoxyProxy toggle)."""
        self.route_pool = RoutePool(routes)
        # Drop pooled clients whose route is gone; close them on the loop.
        active_labels = {route.label for route in routes}
        stale = [
            key for key in self._clients if key[0] not in active_labels
        ]
        for key in stale:
            client = self._clients.pop(key)
            self._loop.submit(self._close_client(client))

    @staticmethod
    async def _close_client(client: httpx.AsyncClient) -> None:
        try:
            await client.aclose()
        except Exception:
            pass

    def _get_client(self, route: Route) -> httpx.AsyncClient:
        """Return a pooled AsyncClient for the route.

        Must be called from the shared event-loop thread (i.e. inside a
        coroutine submitted to it), which is the only place self._clients
        is mutated. The transport pins the proxy and the forced local
        address, so keep-alive connections stay valid across requests.
        """
        key = (route.label, str(self.config["force_ip_family"]))
        client = self._clients.get(key)
        if client is not None and not client.is_closed:
            return client
        transport = httpx.AsyncHTTPTransport(
            proxy=route.proxy,
            verify=not bool(self.config["insecure_tls"]),
            local_address=self._local_address,
            trust_env=False,
            retries=0,
        )
        client = httpx.AsyncClient(
            transport=transport,
            timeout=float(self.config["timeout_seconds"]),
            follow_redirects=False,
        )
        self._clients[key] = client
        return client

    def _request_has_auth(self, client_headers: list[tuple[str, str]]) -> bool:
        """True when the upstream request will carry credentials."""
        configured_key = self.config.get("exa_api_key")
        if isinstance(configured_key, str) and configured_key.strip():
            return True
        for name, _ in client_headers:
            if name.lower() in FINGERPRINT_PASSTHROUGH_HEADERS:
                return True
        return False

    def _next_user_agent(self, fingerprint: bool) -> str:
        """Pick the User-Agent for one request.

        The user_agents rotation list has priority in every mode; the fixed
        OpenCode v2 User-Agent is only a fallback when the list is empty.
        """
        rotated = self.ua_rotator.next()
        if rotated:
            return rotated
        if fingerprint:
            configured = self.config["opencode_user_agent"]
            if isinstance(configured, str) and configured.strip():
                return configured.strip()
            # Never fall back to an empty header: unset lets httpx tag every
            # request with its own python-httpx User-Agent, which is not
            # part of any client fingerprint. The verified OpenCode v2 value
            # is the neutral fallback (jasonxu114514/opencode2api v1.5.2,
            # internal/httpx/client.go, checked 2026-12-25).
            return OPENCODE_V2_USER_AGENT
        return self.user_agent

    def build_headers(
        self,
        client_headers: list[tuple[str, str]],
        body: bytes = b"",
        fingerprint: Optional[bool] = None,
        cloudflare: Optional[bool] = None,
    ) -> dict[str, str]:
        if fingerprint is None:
            fingerprint = bool(self.config["opencode_fingerprint"])
        if cloudflare is None:
            cloudflare = bool(self.config["cloudflare_fingerprint"])
        user_agent = self._next_user_agent(fingerprint)
        if cloudflare:
            headers = self._build_cloudflare_headers(client_headers, body, user_agent)
        elif fingerprint:
            headers = self._build_opencode_headers(client_headers, body, user_agent)
        else:
            headers = self._build_native_headers(client_headers)
        if user_agent:
            headers["User-Agent"] = user_agent
        # exa_api_key is a relay-level credential: it is injected only when
        # the client did not send its own auth, so per-request keys from
        # ?exaApiKey=/x-api-key clients always win (priority documented in
        # api/mcp.ts: x-api-key > Authorization Bearer > ?exaApiKey=).
        lowered = {name.lower() for name in headers}
        configured_key = self.config.get("exa_api_key")
        if (
            isinstance(configured_key, str)
            and configured_key.strip()
            and "x-api-key" not in lowered
            and "authorization" not in lowered
        ):
            headers["x-api-key"] = configured_key.strip()
        return headers

    def _build_native_headers(
        self, client_headers: list[tuple[str, str]]
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        for name, value in client_headers:
            lower_name = name.lower()
            if lower_name in REQUEST_HEADERS_TO_SKIP:
                continue
            headers[name] = value
        headers["Accept-Encoding"] = "identity"
        return headers

    def _build_opencode_headers(
        self, client_headers: list[tuple[str, str]], body: bytes, user_agent: str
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
        headers["User-Agent"] = user_agent
        headers["Accept-Encoding"] = "identity"
        return headers

    def _chrome_client_hints(self, user_agent: str) -> dict[str, str]:
        """Derive Chromium client hints from a Chrome-family User-Agent.

        Firefox and Safari do not send sec-ch-ua headers, so hints are only
        produced when the rotated User-Agent actually is a Chrome build;
        otherwise the header set would contradict itself.
        """
        match = re.search(r"Chrome/(\d+)", user_agent)
        if not match:
            return {}
        major = match.group(1)
        if "Android" in user_agent:
            platform, mobile = "Android", "?1"
        elif "Macintosh" in user_agent or "Mac OS" in user_agent:
            platform, mobile = "macOS", "?0"
        elif "Linux" in user_agent and "Android" not in user_agent:
            platform, mobile = "Linux", "?0"
        else:
            platform, mobile = "Windows", "?0"
        return {
            "sec-ch-ua": (
                f'"Chromium";v="{major}", "Google Chrome";v="{major}", '
                '"Not?A_Brand";v="99"'
            ),
            "sec-ch-ua-mobile": mobile,
            "sec-ch-ua-platform": f'"{platform}"',
        }

    def _build_cloudflare_headers(
        self, client_headers: list[tuple[str, str]], body: bytes, user_agent: str
    ) -> dict[str, str]:
        # Present the request the way a real browser page would when it calls
        # the hosted MCP endpoint from JavaScript: full Sec-Fetch metadata,
        # Chromium client hints and a rotated browser User-Agent. Only
        # authentication headers pass through from the local client.
        headers: dict[str, str] = {}
        protocol_version = str(self.config["opencode_protocol_version"])
        for name, value in client_headers:
            lower_name = name.lower()
            if lower_name in FINGERPRINT_PASSTHROUGH_HEADERS:
                headers[name] = value
            elif lower_name == "mcp-protocol-version":
                protocol_version = value
        headers["Accept"] = "application/json, text/event-stream"
        if body:
            headers["Content-Type"] = "application/json"
        if protocol_version:
            headers["MCP-Protocol-Version"] = protocol_version
        headers["Accept-Language"] = "en-US,en;q=0.9"
        headers["Sec-Fetch-Dest"] = "empty"
        headers["Sec-Fetch-Mode"] = "cors"
        headers["Sec-Fetch-Site"] = "cross-site"
        headers.update(self._chrome_client_hints(user_agent))
        headers["Accept-Encoding"] = "identity"
        return headers

    async def attempt_once(
        self,
        method: str,
        path: str,
        body: bytes,
        client_headers: list[tuple[str, str]],
        fingerprint: Optional[bool] = None,
        cloudflare: Optional[bool] = None,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        route = self.route_pool.next()
        self._logger.debug("route: %s", route.label)
        client = self._get_client(route)
        response = await client.request(
            method,
            self.target_base + path,
            content=body if body else None,
            headers=self.build_headers(
                client_headers, body,
                fingerprint=fingerprint, cloudflare=cloudflare,
            ),
        )
        content = await response.aread()
        self._note_route_result(
            route, response.status_code, content, client_headers
        )
        return response.status_code, list(response.headers.multi_items()), content

    def _note_route_result(
        self,
        route: Route,
        status: int,
        content: bytes,
        client_headers: list[tuple[str, str]],
    ) -> None:
        """Fail a route out of rotation when the upstream provably refuses it.

        Two distinct refusals matter:
          - Cloudflare HTML block page: the egress IP never reaches Exa;
            no credential fixes an IP block, only another exit does.
          - JSON 401/403 on a request without credentials: the keyless path
            is not available from this route (OAuth-forced client gate or a
            network path the server cannot verify).
        """
        if not bool(self.config["auto_failover"]):
            return
        blocked_reason: Optional[str] = None
        if is_cloudflare_block_page(content):
            blocked_reason = "Cloudflare 403 block page (egress IP is WAF-blocked)"
        elif status in (401, 403) and not self._request_has_auth(client_headers):
            blocked_reason = (
                "keyless JSON %d (auth gate: this route cannot do keyless)" % status
            )
        if blocked_reason is None:
            return
        if not self.route_pool.mark_blocked(route.label):
            return
        self._logger.warning(
            "route %s failed over: %s; removing it from rotation",
            route.label,
            blocked_reason,
        )
        remaining = len(self.route_pool.routes) - len(self.route_pool.blocked_labels)
        if remaining == 0 and not self._all_blocked_reported:
            self._all_blocked_reported = True
            self._logger.warning(
                "every route is blocked upstream. Remedies: enable foxyproxy "
                "[X] with a different IPv4 exit, set force_ip_family=ipv4 for "
                "keyless access, or configure exa_api_key / OAuth (?login)."
            )
        elif remaining > 0:
            self._logger.info(
                "%d route(s) still active: %s",
                remaining,
                ", ".join(
                    route.label
                    for route in self.route_pool.routes
                    if route.label not in set(self.route_pool.blocked_labels)
                ),
            )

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
        clients = list(self._clients.values())
        self._clients.clear()
        if clients:
            async def close_all() -> None:
                for client in clients:
                    try:
                        await client.aclose()
                    except Exception:
                        pass

            try:
                self._loop.run(close_all(), timeout=10.0)
            except Exception:
                pass
        self._loop.close()


class RelayHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    relay: ExaMcpRelay
    logger: RelayLogger
    max_body_bytes: int = MAX_BODY_BYTES


class RelayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = f"ExaMcpLocalRelay/{RELAY_VERSION}"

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

        if self.logger.verbose:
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
            try:
                self.wfile.write(content)
            except (BrokenPipeError, ConnectionResetError):
                # The downstream client went away mid-response; nothing to
                # relay to anymore. Swallow instead of traceback-spamming.
                self.close_connection = True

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
        "cloudflare_fingerprint",
        "auto_failover",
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
    if not isinstance(config["user_agents"], list) or not all(
        isinstance(item, str) and item.strip() for item in config["user_agents"]
    ):
        raise ConfigError("user_agents must be a list of nonempty User-Agent strings")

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

    if config["exa_api_key"] is not None and (
        not isinstance(config["exa_api_key"], str) or not config["exa_api_key"].strip()
    ):
        raise ConfigError("exa_api_key must be null or a nonempty string")
    if str(config["force_ip_family"]) not in FORCE_IP_FAMILY_CHOICES:
        raise ConfigError(
            "force_ip_family must be one of: " + ", ".join(FORCE_IP_FAMILY_CHOICES)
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


def classify_probe_result(status: int, body: bytes) -> str:
    """Bucket one probe answer so the panel and the summary stay meaningful.

    ok         a 2xx MCP answer
    limited    HTTP 429 or an RPC-level "limit" error (the free tier is spent)
    blocked    a Cloudflare HTML block page: the egress IP never reached Exa
               (keyless access requires a direct IPv4 path, and datacenter or
               hosting ranges are WAF-blocked before any auth or MCP logic)
    auth       JSON 401/403 from Exa's own gate (OAuth-forced clients, or a
               keyless network path the server cannot verify) — same remedy
               as "blocked": different egress, an API key, or OAuth
    error      any other non-2xx answer
    transport  the request never produced an HTTP status
    """
    if status < 0:
        return "transport"
    head = body[:4096].lower()
    if status == 429:
        return "limited"
    if is_cloudflare_block_page(body):
        return "blocked"
    if status in (401, 403):
        return "auth"
    if b'"error"' in head and b"limit" in head:
        return "limited"
    if 200 <= status < 300:
        return "ok"
    return "error"


BLOCKED_REMEDY_HINT = (
    "probe hint: 403/401 answers mean the request never got a free-tier "
    "answer - this egress IP is Cloudflare-blocked or keyless access is "
    "refused for this network path (keyless needs a direct IPv4). Remedies: "
    "route via foxyproxy [X] with a residential exit, force force_ip_family=ipv4, "
    "or attach an Exa API key (x-api-key header or ?exaApiKey=) / OAuth (?login)."
)


def probe_send(
    relay: ExaMcpRelay, payload: dict[str, Any], timeout: float, logger: RelayLogger
) -> tuple[int, bytes]:
    """Send one probe request bypassing retries to observe raw upstream behavior."""
    body = json.dumps(payload).encode("utf-8")
    # An empty client header list would reach the upstream with no Accept or
    # Content-Type in native mode, which reads as a bot even on a clean
    # egress; probes therefore always force the OpenCode v2 header set.
    try:
        status, _, content = relay._loop.run(
            relay.attempt_once(
                "POST", PROBE_PATH, body, [],
                fingerprint=True, cloudflare=False,
            ),
            timeout=timeout,
        )
        return status, content
    except (httpx.HTTPError, OSError) as exc:
        logger.info("probe transport error: %s: %s", exc.__class__.__name__, exc)
        return -1, b""


def _probe_sleep(stop_event: Optional[threading.Event], seconds: float) -> bool:
    """Sleep between probe requests; returns True when a stop was requested.

    Event.wait() returns as soon as the event is set, so pressing [S]
    stops the probe within the in-flight request instead of waiting out the
    configured probe_delay; time.sleep() would hold the stop for the whole
    delay. CLI probe mode passes no event and keeps the plain sleep.
    """
    if stop_event is not None:
        return stop_event.wait(seconds)
    if seconds > 0:
        time.sleep(seconds)
    return False


def run_probes(
    relay: ExaMcpRelay,
    config: dict[str, Any],
    logger: RelayLogger,
    should_stop: Optional[Callable[[], bool]] = None,
    progress: Optional[Callable[[dict[str, Any]], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> int:
    """Fire randomized search requests in a loop and summarize the responses.

    The TUI runs this in a background thread: should_stop reports the [S] key
    and progress receives live counters for the panel status line; stop_event
    is the same signal as an Event so inter-request sleeps are interruptible.
    Without those arguments (CLI --probe mode) the behavior is unchanged.
    """
    if should_stop is None:
        should_stop = lambda: False  # noqa: E731

    count = int(config["probe_count"])
    delay = float(config["probe_delay_seconds"])
    timeout = float(config["timeout_seconds"]) + 30.0
    summary: dict[int, int] = {}
    total = 0
    errors = 0
    limited = 0
    blocked = 0
    auth = 0
    hinted_blocked = False
    started = time.monotonic()

    def report(last_status: Optional[int] = None) -> None:
        if progress is not None:
            progress(
                {
                    "total": count,
                    "done": total,
                    "limited": limited,
                    # The panel shows one "blocked" bucket that folds in the
                    # JSON auth gate; the log lines keep them distinguishable.
                    "blocked": blocked + auth,
                    "errors": errors,
                    "last_status": last_status,
                    "elapsed": time.monotonic() - started,
                }
            )

    def tally(status: int, body: bytes) -> str:
        """Count one answer and return its classification for log notes."""
        nonlocal errors, limited, blocked, auth, hinted_blocked
        if status < 0:
            errors += 1
            return "transport"
        summary[status] = summary.get(status, 0) + 1
        kind = classify_probe_result(status, body)
        if kind == "limited":
            limited += 1
        elif kind == "blocked":
            blocked += 1
        elif kind == "auth":
            auth += 1
        if kind in ("blocked", "auth") and not hinted_blocked:
            hinted_blocked = True
            logger.info("%s", BLOCKED_REMEDY_HINT)
        return kind

    logger.info("Probe target: %s%s", relay.target_base, PROBE_PATH)
    report()

    for index in range(count):
        if should_stop():
            logger.info("Probe stopped by user after %d request(s)", total)
            break
        if index == 0:
            # Open the session the way opencode v2 does: initialize, the
            # initialized notification, then a tools/list discovery call.
            # api/mcp.ts limits only tools/call, so this handshake is
            # free of the daily allowance.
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
                if should_stop():
                    break
                payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
                if request_id is not None:
                    payload["id"] = request_id
                if params is not None:
                    payload["params"] = params
                status, body = probe_send(relay, payload, timeout, logger)
                total += 1
                kind = tally(status, body)
                note = "" if kind == "ok" else " [%s]" % kind
                logger.info("probe handshake %s <- %d%s", method, status, note)
                report(status)
                if _probe_sleep(stop_event, min(delay, 0.2)):
                    break
            if should_stop():
                logger.info("Probe stopped by user after %d request(s)", total)
                break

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
        kind = tally(status, body)
        if kind == "transport":
            logger.info(
                "probe %d/%d query=%r <- transport error", index + 1, count, query
            )
        else:
            text = body.decode("utf-8", "replace")
            note = "" if kind == "ok" else " [%s]" % kind
            logger.info(
                "probe %d/%d query=%r <- %d%s", index + 1, count, query, status, note
            )
            # The block/auth hint already explains HTML 403s and JSON 401/403;
            # dump bodies only for the remaining error kinds.
            if status >= 400 and kind == "error":
                logger.info("probe response body: %s", text[:200])
        report(status)
        if index + 1 < count and _probe_sleep(stop_event, delay):
            logger.info("Probe stopped by user after %d request(s)", total)
            break

    for status in sorted(summary):
        logger.info("Probe summary: HTTP %d -> %d request(s)", status, summary[status])
    logger.info(
        "Probe summary: %d request(s), %d transport error(s), %d limited, "
        "%d blocked/auth, %.1fs elapsed",
        total,
        errors,
        limited,
        blocked + auth,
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
    if args.cloudflare_fingerprint is not None:
        config["cloudflare_fingerprint"] = args.cloudflare_fingerprint
    if args.opencode_user_agent is not None:
        config["opencode_user_agent"] = args.opencode_user_agent
    if args.opencode_protocol_version is not None:
        config["opencode_protocol_version"] = args.opencode_protocol_version
    if args.exa_api_key is not None:
        config["exa_api_key"] = args.exa_api_key
    if args.force_ip_family is not None:
        config["force_ip_family"] = args.force_ip_family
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
        "--cloudflare-fingerprint",
        dest="cloudflare_fingerprint",
        action="store_true",
        help="Send a browser-shaped header set (Cloudflare fingerprint mode)",
    )
    parser.add_argument(
        "--no-cloudflare-fingerprint",
        dest="cloudflare_fingerprint",
        action="store_false",
        help="Disable the Cloudflare browser fingerprint mode",
    )
    parser.set_defaults(cloudflare_fingerprint=None)
    parser.add_argument(
        "--opencode-user-agent",
        help="Fallback User-Agent for OpenCode v2 fingerprint mode "
        "(user_agents rotation has priority)",
    )
    parser.add_argument(
        "--opencode-protocol-version",
        help="MCP protocol date version to advertise in fingerprint mode",
    )
    parser.add_argument(
        "--exa-api-key",
        dest="exa_api_key",
        help="Exa API key injected as x-api-key on requests without client auth",
    )
    parser.add_argument(
        "--force-ip-family",
        dest="force_ip_family",
        choices=FORCE_IP_FAMILY_CHOICES,
        help="Bind upstream sockets to an address family; keyless access "
        "requires IPv4, so the default is ipv4",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Send randomized probe requests in the console instead of the TUI",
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
    parser.add_argument(
        "--no-tui",
        action="store_true",
        help="Run the server without the interactive TUI panel",
    )
    return parser


def enable_windows_vt() -> None:
    """Turn on ANSI escape processing on Windows 10+ consoles."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        # Old conhost without VT support: the panel still works, escapes may
        # show as stray glyphs; nothing worse happens.
        pass


class KeyReader:
    """Non-blocking single-key reader for the TUI (Windows and POSIX)."""

    def __init__(self) -> None:
        self._posix_setup = False
        self._old_termios: Optional[list] = None
        if os.name != "nt" and sys.stdin.isatty():
            try:
                import termios
                import tty

                self._old_termios = termios.tcgetattr(sys.stdin.fileno())
                tty.setcbreak(sys.stdin.fileno())
                self._posix_setup = True
            except Exception:
                self._old_termios = None

    def read_key(self, timeout: float) -> Optional[str]:
        if os.name == "nt":
            import msvcrt

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if msvcrt.kbhit():
                    ch = msvcrt.getwch()
                    if ch in ("\x00", "\xe0"):
                        # Arrow / function key: swallow the second code.
                        msvcrt.getwch()
                        return None
                    return ch
                time.sleep(0.02)
            return None
        if not self._posix_setup:
            time.sleep(timeout)
            return None
        import select

        ready, _, _ = select.select([sys.stdin], [], [], timeout)
        if ready:
            return sys.stdin.read(1)
        return None

    def close(self) -> None:
        if self._posix_setup and self._old_termios is not None:
            try:
                import termios

                termios.tcsetattr(
                    sys.stdin.fileno(), termios.TCSADRAIN, self._old_termios
                )
            except Exception:
                pass


class PanelTui:
    """In-place TUI panel, modeled on the mozvpn live panel.

    The panel occupies the last N lines of the terminal. Every log line is
    written above it (cursor lifts N lines, line is printed, panel is
    redrawn), so logs stay in the scrollback while the panel never duplicates
    itself. Redraws happen on state changes and once per tick while a probe
    runs; idle state costs nothing.
    """

    TICK_SECONDS = 0.2

    def __init__(
        self,
        relay: ExaMcpRelay,
        config: dict[str, Any],
        logger: RelayLogger,
        server: RelayHTTPServer,
        server_thread: threading.Thread,
    ) -> None:
        self.relay = relay
        self.config = config
        self.logger = logger
        self.server = server
        self.server_thread = server_thread
        self.lang = "en"
        self.help_visible = False
        self.panel_height = 0
        self._lock = threading.RLock()
        self._dirty = True
        self.probe: dict[str, Any] = {
            "running": False,
            "finished": False,
            "total": 0,
            "done": 0,
            "limited": 0,
            "blocked": 0,
            "errors": 0,
            "last_status": None,
            "elapsed": 0.0,
        }
        self._probe_stop = threading.Event()
        self._probe_thread: Optional[threading.Thread] = None
        enable_windows_vt()
        logger.attach_tui(self)

    # ------------------------------------------------------------------ text

    def _label(self, key: str) -> str:
        return TUI_LABELS[self.lang][key]

    def _clip(self, line: str) -> str:
        # Clip by display cells, not characters, and keep one column spare.
        # Emoji are two cells wide, and a line that is exactly `columns`
        # cells long auto-wraps; the extra visual row desyncs the counted
        # panel height from the real one, so every later cursor lift lands
        # one line off (the "stopping probe...unning" corruption).
        columns = max(shutil.get_terminal_size((100, 30)).columns - 1, 8)
        out: list[str] = []
        cells = 0
        for char in line:
            if unicodedata.combining(char):
                continue
            char_cells = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
            if cells + char_cells > columns:
                break
            out.append(char)
            cells += char_cells
        return "".join(out)

    # ---------------------------------------------------------------- render

    def _render(self) -> list[str]:
        with self._lock:
            state = "running" if self.server_thread.is_alive() else "stopped"
            routes = self.relay.route_pool.routes
            native = [route for route in routes if route.proxy is None]
            proxies = [route for route in routes if route.proxy is not None]
            if native and proxies:
                routes_text = self._label("routes_native") + self._label(
                    "routes_native_and"
                ).format(n=len(proxies))
            elif native:
                routes_text = self._label("routes_native")
            elif proxies:
                routes_text = self._label("routes_proxies").format(n=len(proxies))
            else:
                routes_text = self._label("routes_none")
            blocked_labels = self.relay.route_pool.blocked_labels
            if blocked_labels:
                routes_text += " · " + self._label("routes_blocked").format(
                    n=len(blocked_labels)
                )

            on, off = self._label("on"), self._label("off")
            fingerprint = on if self.config["opencode_fingerprint"] else off
            cloudflare = on if self.config["cloudflare_fingerprint"] else off
            verbose = on if self.config["verbose"] else off
            api_key = on if self.config.get("exa_api_key") else off
            foxyproxy = (
                on + f" ({self._label('foxyproxy_count').format(n=len(proxies))})"
                if self.config["foxyproxy_enabled"]
                else off
            )

            # "last" renders as "-" until the first probe answer arrives.
            fmt_probe = dict(self.probe)
            if fmt_probe.get("last_status") is None:
                fmt_probe["last"] = "-"
            else:
                fmt_probe["last"] = str(fmt_probe["last_status"])

            if self.probe["running"]:
                probe_text = self._label("probe_running").format(**fmt_probe)
            elif self.probe["finished"]:
                probe_text = self._label("probe_done").format(**fmt_probe)
            else:
                probe_text = self._label("probe_idle")

            lines = [
                f"🔒 Exa MCP Local Relay v{RELAY_VERSION} — {self._label(state)}",
                f"→ listen: {self.config['listen']}   target: {self.config['target']}",
                f"🛣 routes: {routes_text}",
                (
                    f"🕵 fingerprint: {fingerprint}   ☁ cloudflare: {cloudflare}   "
                    f"🦊 foxyproxy: {foxyproxy}   🔑 key: {api_key}   "
                    f"🔎 verbose: {verbose}   🌐 lang: {self.lang}"
                ),
                f"📊 PROBE: {probe_text}",
                "─" * 80,
            ]
            if self.help_visible:
                lines.extend(TUI_HELP[self.lang])
                lines.append("─" * 80)
            lines.append(self._label("keys"))
            return [self._clip(line) for line in lines]

    def _draw(self) -> None:
        with self._lock:
            lines = self._render()
            chunk: list[str] = []
            if self.panel_height:
                chunk.append("\x1b[%dA" % self.panel_height)
            for line in lines:
                chunk.append("\x1b[2K" + line + "\n")
            chunk.append("\x1b[J")
            sys.stdout.write("".join(chunk))
            sys.stdout.flush()
            self.panel_height = len(lines)
            self._dirty = False

    def log_line(self, line: str) -> None:
        """Write one log line above the panel and redraw the panel."""
        with self._lock:
            lines = self._render()
            chunk: list[str] = []
            if self.panel_height:
                chunk.append("\x1b[%dA" % self.panel_height)
            chunk.append(self._clip(line) + "\n")
            for panel_line in lines:
                chunk.append("\x1b[2K" + panel_line + "\n")
            chunk.append("\x1b[J")
            sys.stdout.write("".join(chunk))
            sys.stdout.flush()
            self.panel_height = len(lines)

    # --------------------------------------------------------------- actions

    def _toggle_fingerprint(self) -> None:
        with self._lock:
            new_value = not bool(self.config["opencode_fingerprint"])
            self.config["opencode_fingerprint"] = new_value
            if new_value:
                # The two fingerprints are mutually exclusive header sets.
                self.config["cloudflare_fingerprint"] = False
        self.logger.info(
            "OpenCode v2 fingerprint -> %s", "on" if new_value else "off"
        )

    def _toggle_cloudflare(self) -> None:
        with self._lock:
            new_value = not bool(self.config["cloudflare_fingerprint"])
            self.config["cloudflare_fingerprint"] = new_value
            if new_value:
                self.config["opencode_fingerprint"] = False
        self.logger.info(
            "Cloudflare browser fingerprint -> %s", "on" if new_value else "off"
        )

    def _toggle_foxyproxy(self) -> None:
        with self._lock:
            new_value = not bool(self.config["foxyproxy_enabled"])
            trial = dict(self.config)
            trial["foxyproxy_enabled"] = new_value
        try:
            routes = collect_routes(trial, self.logger)
        except ConfigError as exc:
            self.logger.error("foxyproxy toggle failed: %s", exc)
            return
        with self._lock:
            self.config["foxyproxy_enabled"] = new_value
        self.relay.set_routes(routes)
        self.logger.info(
            "foxyproxy -> %s, %d route(s) active", "on" if new_value else "off",
            len(routes),
        )

    def _toggle_verbose(self) -> None:
        with self._lock:
            new_value = not bool(self.config["verbose"])
            self.config["verbose"] = new_value
        self.logger.set_verbose(new_value)
        self.logger.info("verbose -> %s", "on" if new_value else "off")

    def _start_probe(self) -> None:
        with self._lock:
            if self.probe["running"]:
                self.logger.warning("probe is already running")
                return
            self._probe_stop = threading.Event()
            self.probe = {
                "running": True,
                "finished": False,
                "total": int(self.config["probe_count"]),
                "done": 0,
                "limited": 0,
                "blocked": 0,
                "errors": 0,
                "last_status": None,
                "elapsed": 0.0,
            }
        self.logger.info("probe started: %d request(s) planned", self.probe["total"])
        self._probe_thread = threading.Thread(
            target=self._probe_worker, name="exa-probe", daemon=True
        )
        self._probe_thread.start()

    def _stop_probe(self) -> None:
        if self._probe_stop.is_set() or not self.probe["running"]:
            self.logger.info("probe is not running")
            return
        # Setting the event is enough: the probe loop checks the flag before
        # every request and Event.wait() interrupts the inter-request sleep,
        # so the probe stops within the in-flight request.
        self._probe_stop.set()
        self.logger.info("stopping probe...")

    def _probe_worker(self) -> None:
        stop_event = self._probe_stop

        def progress(update: dict[str, Any]) -> None:
            with self._lock:
                self.probe.update(update)

        try:
            run_probes(
                self.relay,
                self.config,
                self.logger,
                should_stop=stop_event.is_set,
                progress=progress,
                stop_event=stop_event,
            )
        except Exception as exc:  # never kill the TUI from the probe thread
            self.logger.error("probe crashed: %s: %s", exc.__class__.__name__, exc)
        finally:
            with self._lock:
                self.probe["running"] = False
                self.probe["finished"] = True
                self._dirty = True  # repaint the final status line

    # ------------------------------------------------------------------- run

    def run(self) -> None:
        self._draw()
        reader = KeyReader()
        try:
            while True:
                key = reader.read_key(self.TICK_SECONDS)
                if key is not None:
                    # Normalize Cyrillic-layout keystrokes to the Latin key
                    # at the same physical position, so every hotkey works
                    # regardless of the active keyboard layout.
                    key = normalize_hotkey(key)
                    if key in ("q", "Q", "\x03"):
                        break
                    if key in ("h", "H", "?"):
                        self.help_visible = not self.help_visible
                        self._dirty = True
                    elif key in ("f", "F"):
                        self._toggle_fingerprint()
                    elif key in ("c", "C"):
                        self._toggle_cloudflare()
                    elif key in ("x", "X"):
                        self._toggle_foxyproxy()
                    elif key in ("v", "V"):
                        self._toggle_verbose()
                    elif key in ("p", "P"):
                        self._start_probe()
                    elif key in ("s", "S"):
                        self._stop_probe()
                    elif key in ("l", "L"):
                        self.lang = "ru" if self.lang == "en" else "en"
                        self._dirty = True
                with self._lock:
                    probe_running = self.probe["running"]
                # Repaint while a probe updates the status line, or once after
                # any state change. Idle panels are not redrawn at all.
                if probe_running or self._dirty:
                    self._draw()
        finally:
            reader.close()
            # Signal a running probe without logging "not running" noise.
            self._probe_stop.set()
            self.logger.info("relay stopped by user")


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
        # Non-interactive probe mode: console output, exactly as before.
        try:
            return run_probes(relay, config, logger)
        finally:
            relay.close()

    host, port = parse_listen(str(config["listen"]))
    try:
        server = RelayHTTPServer((host, port), RelayHandler)
    except OSError as exc:
        print("error: cannot listen on %s: %s" % (config["listen"], exc), file=sys.stderr)
        relay.close()
        return 2
    server.relay = relay
    server.logger = logger
    server.max_body_bytes = int(config["max_body_mb"]) * 1024 * 1024

    server_thread = threading.Thread(
        target=server.serve_forever, name="exa-relay-server", daemon=True
    )
    server_thread.start()

    interactive = (
        not args.no_tui
        and sys.stdin.isatty()
        and sys.stdout.isatty()
    )
    try:
        if interactive:
            # The panel is drawn once here; everything after that (startup
            # logs, requests, probes) is written above it and the panel is
            # repainted in place.
            tui = PanelTui(relay, config, logger, server, server_thread)
            logger.info(
                "Listening on %s, relaying to %s", config["listen"], config["target"]
            )
            logger.info("Routes: %s", ", ".join(route.label for route in routes))
            tui.run()
        else:
            logger.info(
                "Listening on %s, relaying to %s", config["listen"], config["target"]
            )
            logger.info("Routes: %s", ", ".join(route.label for route in routes))
            logger.info("TUI disabled, press Ctrl+C to stop")
            while server_thread.is_alive():
                time.sleep(0.5)
    except KeyboardInterrupt:
        logger.info("Interrupted, shutting down")
    finally:
        server.shutdown()
        server.server_close()
        relay.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
