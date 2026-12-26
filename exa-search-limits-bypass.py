#!/usr/bin/env python3
"""A local, policy-compliant relay for the hosted Exa MCP endpoint.

v1.6.4, this revision:
  * The "[C] cloudflare+warp never starts" defect is fixed at the protocol
    layer.  _WarpKeypair.encrypt/_WarpKeypair.decrypt composed the WireGuard
    transport AEAD nonce backwards: counter (LE64) first, then 4 zero bytes.
    The WireGuard spec composes it the other way round - "32 bits of zeros
    followed by the 64-bit little-endian value of counter" (wireguard.com/
    protocol, AEAD definition) - and wireguard-go writes the counter into
    nonce[4:] of a zeroed 12-byte nonce (device/send.go RoutineEncryption;
    the receive path mirrors it).  The consequence was exactly the reported
    behavior: the handshake itself still completed, because every handshake
    AEAD call uses the hardcoded all-zero counter-0 nonce, which is
    identical under either byte order, so the session looked established
    and the panel showed "cloudflare: starting... / warp: starting...".
    But every transport packet was then encrypted under a nonce Cloudflare's
    endpoint never accepts: the server silently dropped all of them, no TCP
    data ever crossed the tunnel, the cdn-cgi/trace verification never saw
    warp=on, and after warp_startup_timeout the toggle failed closed - on
    every retry, on every network, no matter how many endpoints raced.  The
    nonce composition now follows the spec (zeros first, LE64 counter
    second) in both directions; nothing else in the tunnel, the candidate
    racing, the lifecycle or the fail-closed behavior changed.  No new
    dependencies: the fix is byte order only, and the relay keeps running
    on the same modules as before.

v1.6.3, this revision:
  * The built-in WARP tunnel now races Cloudflare's WARP endpoints over BOTH
    address families, IPv6 anycast first.  The v1.6.2 candidate set was
    IPv4-only (socket.getaddrinfo pinned to AF_INET, the UDP socket bound to
    "0.0.0.0", resolved addresses truncated to two), so on a line that
    filters outbound UDP to Cloudflare's IPv4 WARP ranges every handshake
    initiation died silently - exactly the reported "WARP handshake gave up
    after 12 attempt(s)" while jasonxu114514/opencode2api's WARP egress kept
    working on the same network: its internal/warp keeps an IPv6 socket
    beside the IPv4 one (internal/warp/bind.go simpleBind), resolves both
    record types, prefers IPv6 endpoints (internal/warp/exit.go
    preferIPv6Endpoints) and carries an IPv6 anycast fallback endpoint
    (internal/warp/registrar.go fallbackEndpoints).  warp2s5, the project
    the built-in tunnel is adapted from, orders its candidates IPv6-first
    for the same measured reason.  The tunnel now opens one UDP socket per
    family, sends every initiation to the IPv4 and IPv6 candidates alike,
    and keeps using whichever endpoint actually answers for transport data.
    A missing IPv6 route only removes the IPv6 candidates (send errors are
    swallowed per endpoint); on an IPv4-only host the reachable candidate
    set and the failure behavior are unchanged from v1.6.2.

v1.6.2, this revision:
  * [C] no longer freezes the whole panel while the WARP egress is being
    brought up.  _toggle_cloudflare ran collect_routes (WarpManager
    .ensure_ready: tunnel handshakes plus verify_warp_exit polling) on the
    key-reader thread, so on a network that filters outbound UDP to
    Cloudflare every hotkey ([F] [X] [V] [P] [S] [L] [H] and even [Q]) was
    dead for the whole warp_startup_timeout (60s default) plus the
    handshake give-up window - exactly the reported "handshake gave up
    after 12 attempt(s)" followed by a panel that ignored every key.  The
    toggle now runs on a daemon worker thread, the same way [P] runs the
    probe: the key loop keeps reading keys immediately, a second [C] while
    the bring-up is still running is ignored with a warning instead of
    stacking another blocking call, and the panel shows "cloudflare: /
    warp: starting..." until the bring-up succeeds or fails.  The fail-
    closed behavior is unchanged: config and routes are only swapped in
    after the WARP exit has proven warp=on; on failure the old routes stay
    active and the old panel state is kept.
  * The tunnel itself still needs outbound UDP to Cloudflare (WireGuard
    ports 2408, 500, 1701, 4500 plus the alternates already raced); a
    network that blocks all of them keeps the handshake from ever
    completing, and the relay reports that instead of hanging the UI.

v1.6.1, this revision:
  * [C] (cloudflare+warp) actually turns the pair on now.  Three lifecycle
    defects kept it off and produced the reported
    "OSError: [Errno 10048] error while attempting to bind on address
    ('127.0.0.1', 25344)" loop:
      - main() only created the WarpManager when warp_enabled was already
        on at startup, so with the default config every [C] keypress built
        a throwaway manager inside collect_routes, started a new BuiltinWarpProxy
        and, on failure, dropped it without stopping it.  The first press's
        SOCKS5 listener kept 127.0.0.1:25344 bound forever, and every later
        press crashed a fresh tunnel on that bound port (WinError 10048),
        re-registered/re-read the account and re-logged "Reusing WARP
        device" each time.  One manager now lives for the whole process
        (also created as a fallback in the panel), so presses share the
        live egress instead of leaking one per keypress.
      - _start_builtin early-returned on an existing proxy even when that
        proxy had errored or its thread had died; it now stops the dead
        proxy and starts a fresh tunnel, so retrying [C] after a failure
        really retries.
      - BuiltinWarpProxy._run left half-started components (the WireGuard
        UDP socket, timer tasks) running when the bootstrap failed mid-way,
        e.g. on the SOCKS5 bind; they are shut down on the failure path now.
  * The built-in tunnel races the full set of UDP ports the WARP WireGuard
    endpoints are known to listen on (2408, 500, 1701, 4500 plus the
    854-894 alternates, the same list warp2s5/warp-plus use), ordered
    port-major the way warp2s5 orders its candidates.  A network that
    filters the classic 2408 often still passes one of the alternates,
    which is exactly the "WARP handshake gave up after 12 attempt(s)"
    case.

v1.6, this revision:
  * The WARP egress no longer needs an external helper.  The relay ships a
    built-in userspace tunnel adapted from mpmp666/warp2s5: a pure-Python
    WireGuard client (Noise_IKpsk2 over UDP; BLAKE2s from hashlib, X25519 and
    ChaCha20-Poly1305 from the cryptography package), a userspace IPv4/TCP
    stack and a local SOCKS5 listener, all on one asyncio loop thread - no
    wireproxy, no wg-quick, no TUN device, nothing outside pip packages.
    warp_helper now defaults to "builtin"; the legacy value "wireproxy"
    automatically falls back to the built-in tunnel when the binary is not
    installed (the reported "WARP helper 'wireproxy' was not found on PATH"
    error is gone), and naming a real helper binary still spawns it.
  * WARP registration now persists the device client_id, and the tunnel
    sends it as the WireGuard reserved header bytes (config.client_id ->
    3 bytes) that Cloudflare's endpoint expects in every packet.  State
    files written by v1.5 are refreshed once via GET /reg/{id} instead of
    burning a fresh registration.
  * Handshake initiations race the endpoint port set (2408 plus the 500 /
    1701 / 4500 alternates the official client uses) and lock onto the
    first endpoint that answers, so a network filtering one port still
    brings the tunnel up.
  * [C] now toggles cloudflare+warp together, as the panel label says:
    browser-shaped headers plus the WARP egress route, rebuilt live through
    the existing collect_routes path.

v1.5, this revision:
  * Root cause of the persistent Cloudflare refusals found by comparing with
    jasonxu114514/opencode2api v1.5.2: that gateway does not beat Cloudflare
    with headers at all. Since the "feat(egress): route free-model traffic
    through userspace WARP" commit it carries its upstream traffic through a
    userspace Cloudflare WARP tunnel (internal/warp: device registration
    against api.cloudflareclient.com, WireGuard over UDP/2408, gVisor
    netstack; adapted from sudogeeker/ai-route, MIT), so its requests leave
    from a WARP exit that Cloudflare's own WAF does not block. No header set
    - OpenCode v2, browser sec-ch-ua/Sec-Fetch, rotated User-Agents - can
    cure a WAF block of the egress IP, which is exactly what the [C] mode
    could not fix (documented here since v1.4). The missing piece was the
    egress, not the headers.
  * New WARP egress route replicating that approach end to end:
      - warp_enabled turns it on. The relay registers a WARP device with
        Cloudflare's client API (same call shape as opencode2api
        internal/warp/registrar.go and the wgcf project: okhttp/3.12.1 +
        CF-Client-Version a-6.3-1922, an X25519 keypair, POST /reg, PATCH
        warp_enabled), persists the account in warp_state_file (chmod 600)
        so restarts never re-register, and honors the registration 429 with
        its Retry-After (12s default pause, 5min clamp - opencode2api's
        pacing).
      - write_warp_config emits a wgcf-style WireGuard profile for the
        device.
      - A userspace WireGuard-to-SOCKS5 runtime provides the tunnel without
        root or TUN devices: by default wireproxy
        (github.com/windtf/wireproxy, ISC; `wireproxy -c <profile>`) with
        [Socks5] BindAddress on 127.0.0.1:25344. warp_helper names the
        binary, warp_spawn=false uses an already-running runtime instead
        (warp2s5, warp-plus, plain wireproxy -d, ...). WARP needs outbound
        UDP to Cloudflare on port 2408; a network that blocks it prevents
        the tunnel from coming up.
      - Before the route is trusted, the exit is verified against
        Cloudflare's trace endpoint: warp=on / warp=plus is required, the
        verified egress IP is logged, and failures fail closed with the
        reason (helper exit code, trace state, or timeout).
      - The WARP SOCKS5 endpoint joins the route pool as label "warp" and
        takes part in the existing auto-failover like any other route.
  * Loopback bind fix required by the WARP route: force_ip_family pinned ALL
    upstream sockets to the LAN's local address, which cannot reach a
    loopback proxy (127.0.0.1). Binding is now skipped for loopback proxy
    hosts; direct routes keep the documented IPv4 pin.
  * New options: --warp/--no-warp, --warp-helper, --warp-socks5,
    --warp-register (register + write the profile, then exit). The TUI help
    and the status line show the WARP state.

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
import base64
import concurrent.futures
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
import random
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import unicodedata
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional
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

# The built-in WARP tunnel needs real X25519 and ChaCha20-Poly1305
# implementations; pure-Python primitives would be too slow for per-packet
# crypto.  Only the WARP mode requires this package - the rest of the relay
# (including WARP registration, which keeps its dependency-free X25519) runs
# without it.
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    CRYPTOGRAPHY_AVAILABLE = True
except ModuleNotFoundError:  # checked where the built-in tunnel is started
    CRYPTOGRAPHY_AVAILABLE = False

RELAY_VERSION = "1.6.4"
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

# ---------------------------------------------------------------------------
# Cloudflare WARP egress (the opencode2api approach, see the v1.5 notes).
#
# opencode2api v1.5.2 survives Cloudflare-fronted upstreams because it routes
# traffic through a userspace Cloudflare WARP tunnel (internal/warp, adapted
# from sudogeeker/ai-route, MIT), not because of its header set. This relay
# replicates the egress: it registers a WARP device with Cloudflare's client
# API, writes a WireGuard profile, and drives a userspace
# WireGuard-to-SOCKS5 runtime (wireproxy by default) whose local SOCKS5
# endpoint becomes a normal relay route.
# ---------------------------------------------------------------------------
# Cloudflare WARP client API base, paired with the Android client release the
# CF-Client-Version header below names (verified against the wgcf project and
# opencode2api internal/warp/registrar.go, 2026-12-26).
WARP_API_BASE = "https://api.cloudflareclient.com/v0a1922"
WARP_API_HEADERS = {
    "User-Agent": "okhttp/3.12.1",
    "CF-Client-Version": "a-6.3-1922",
    "Content-Type": "application/json",
}
# Registration body: the same field set opencode2api internal/warp/registrar.go
# sends. Cloudflare rate-limits device creation with 429 + Retry-After.
WARP_REGISTRATION_BODY: dict[str, str] = {
    "key": "",  # filled with the fresh public key at registration time
    "install_id": "",
    "fcm_token": "",
    "tos": "2021-09-14T17:00:00.000+00:00",
    "type": "Android",
    "model": "PC",
    "serial_number": "",
    "locale": "en_US",
}
# Registration rate-limit pacing, handled the way opencode2api
# internal/warp/registrar.go handles it: a default pause when Retry-After is
# missing, a hard clamp so a hostile header cannot freeze the relay, and a
# bounded number of retries.
WARP_RATE_LIMIT_PAUSE = 12.0
WARP_RATE_LIMIT_MAX = 300.0
WARP_REGISTRATION_ATTEMPTS = 3
# Exit verification: Cloudflare's trace endpoint reports warp=on / warp=plus
# when the request really leaves through WARP.
WARP_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
# UDP ports the WARP WireGuard endpoints are known to listen on; the built-in
# tunnel races all of them.  Beyond the official client's classic 2408/500/
# 1701/4500 set this includes the 854-894 alternates - the same ENDPOINT_PORTS
# list mpmp666/warp2s5 uses ("ports the WARP wireguard endpoints are known to
# listen on", the same anycast ranges warp-plus scans), because a network that
# filters the classic ports often still passes one of the alternates.
WARP_FALLBACK_PORTS = (
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894,
)

# Known anycast WARP endpoint hosts raced beside the device's registered
# endpoint, the same fallback set opencode2api keeps in
# internal/warp/registrar.go (fallbackEndpoints), including the IPv6 anycast
# address: on a network that filters UDP to Cloudflare's IPv4 WARP ranges
# the IPv6 candidates are usually what still answers.
WARP_FALLBACK_ENDPOINTS = (
    "engage.cloudflareclient.com",
    "162.159.192.1",
    "162.159.193.1",
    "2606:4700:d0::a29f:c001",
)

# Upper bound on raced endpoints per handshake attempt (opencode2api probes
# at most probeCandidates=10 endpoints; this keeps the wider port sweep in
# trade while bounding the per-attempt packet count).
WARP_MAX_ENDPOINTS = 24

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
    "warp_enabled": False,
    "warp_helper": "builtin",
    "warp_socks5": "socks5://127.0.0.1:25344",
    "warp_spawn": True,
    "warp_state_file": "exa-warp.account.json",
    "warp_config_file": "exa-warp.conf",
    "warp_verify_url": WARP_TRACE_URL,
    "warp_startup_timeout": 60.0,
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
        "starting": "starting...",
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
            "⌨ [F] fingerprint  [C] cloudflare+warp  [X] foxyproxy  [V] verbose  "
            "[P] probe  [S] stop  [L] language  [H] help  [Q] quit"
        ),
    },
    "ru": {
        "running": "🟢 работает",
        "stopped": "⛔ остановлен",
        "on": "вкл",
        "off": "выкл",
        "starting": "запуск...",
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
            "⌨ [F] fingerprint  [C] cloudflare+warp  [X] foxyproxy  [V] verbose  "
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
        "  cloudflare   [C] toggles cloudflare+warp together: browser-shaped headers",
        "               (Chrome sec-ch-ua / Sec-Fetch plus a rotated User-Agent) AND",
        "               the WARP egress route. Header mimicry cannot change the TLS",
        "               fingerprint of python-httpx, so the WARP egress is what",
        "               actually cures an egress-IP block.",
        "  foxyproxy    Routes are rebuilt live from the FoxyProxy JSON files listed",
        "               in foxyproxy_paths; [X] toggles them without a restart.",
        "  warp         Routes upstream traffic through a Cloudflare WARP egress:",
        "               the relay registers a WARP device, then runs a built-in",
        "               userspace tunnel (pure-Python WireGuard client +",
        "               userspace TCP stack + local SOCKS5 listener, adapted",
        "               from github.com/mpmp666/warp2s5) - no external binary",
        "               needed. Only the cryptography package and outbound UDP",
        "               to Cloudflare (ports 2408, 500, 1701, 4500) are",
        "               required. This is what jasonxu114514/opencode2api does",
        "               to survive Cloudflare - header mimicry alone cannot",
        "               fix an egress-IP block.",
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
        "  cloudflare   [C] включает cloudflare+warp вместе: заголовки браузера",
        "               (Chrome sec-ch-ua / Sec-Fetch и ротируемый User-Agent) И",
        "               WARP-выход. Мимикрия заголовков не меняет TLS-отпечаток",
        "               python-httpx, поэтому блок по IP лечит именно WARP-выход.",
        "  foxyproxy    Маршруты перестраиваются на лету из JSON-файлов FoxyProxy,",
        "               указанных в foxyproxy_paths; [X] переключает их без перезапуска.",
        "  warp         Направляет трафик через WARP-выход Cloudflare: релей",
        "               регистрирует WARP-устройство и запускает встроенный",
        "               userspace-туннель (чистый Python: WireGuard-клиент +",
        "               userspace TCP-стек + локальный SOCKS5, по мотивам",
        "               github.com/mpmp666/warp2s5) - без внешних утилит.",
        "               Нужны только пакет cryptography и исходящий UDP к",
        "               Cloudflare (порты 2408, 500, 1701, 4500). Именно так",
        "               работает jasonxu114514/opencode2api против Cloudflare -",
        "               одной мимикрией заголовков блок по IP не вылечить.",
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
            local_address=self._bind_address_for(route),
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

    def _bind_address_for(self, route: Route) -> Optional[str]:
        """Local bind address for one route, honoring loopback proxies.

        force_ip_family pins upstream sockets to the machine's LAN address so
        keyless traffic leaves through a direct IPv4 path. That pin must not
        apply to a loopback proxy host (the default WARP SOCKS5 endpoint
        127.0.0.1:25344 is one): a socket bound to the LAN address cannot
        reach the loopback interface, so binding is skipped there while
        direct routes and non-loopback proxies keep the pin.
        """
        if self._local_address is None or route.proxy is None:
            return self._local_address
        try:
            host = urlparse(route.proxy).hostname or ""
        except ValueError:
            return self._local_address
        host = host.strip("[]")
        if host in {"localhost", "::1"} or host.startswith("127."):
            return None
        return self._local_address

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

    if not isinstance(config["warp_enabled"], bool):
        raise ConfigError("warp_enabled must be a boolean")
    if not isinstance(config["warp_spawn"], bool):
        raise ConfigError("warp_spawn must be a boolean")
    for key in (
        "warp_helper",
        "warp_socks5",
        "warp_state_file",
        "warp_config_file",
        "warp_verify_url",
    ):
        if not isinstance(config[key], str) or not config[key].strip():
            raise ConfigError(f"{key} must be a nonempty string")
    if not str(config["warp_socks5"]).lower().startswith(
        ("socks5://", "socks5h://")
    ):
        raise ConfigError("warp_socks5 must be a socks5:// or socks5h:// URL")
    if (
        not isinstance(config["warp_startup_timeout"], (int, float))
        or isinstance(config["warp_startup_timeout"], bool)
        or not 5 <= float(config["warp_startup_timeout"]) <= 600
    ):
        raise ConfigError("warp_startup_timeout must be a number from 5 to 600")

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
    config: dict[str, Any],
    logger: RelayLogger,
    warp_manager: Optional[WarpManager] = None,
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

    # Check SOCKS5 support before any WARP helper is started, so a missing
    # socksio package fails fast with a clear message instead of after the
    # egress has been brought up for nothing.
    warp_will_be_socks5 = bool(config["warp_enabled"]) and str(
        config["warp_socks5"]
    ).lower().startswith(("socks5://", "socks5h://"))
    if warp_will_be_socks5 or any(
        route.proxy and route.proxy.startswith("socks5://") for route in routes
    ):
        if importlib.util.find_spec("socksio") is None:
            raise ConfigError(
                "SOCKS5 proxies require the socksio package. "
                'Install it with: python -m pip install "httpx[socks]"'
            )

    if config["warp_enabled"]:
        # Bring the WARP egress up (register, profile, helper) and verify its
        # exit before it joins the pool; failures raise WarpError and fail
        # closed, because a warp=off route defeats the purpose of the mode.
        if warp_manager is None:
            warp_manager = WarpManager(config, logger)
        socks5_url = warp_manager.ensure_ready()
        routes.append(Route(label="warp", proxy=socks5_url))
        logger.info("WARP route active: %s", socks5_url)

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


# ---------------------------------------------------------------------------
# Cloudflare WARP egress: registration, WireGuard profile, helper runtime.
# ---------------------------------------------------------------------------


class WarpError(Exception):
    """Raised when the WARP egress cannot be established."""


def _x25519_clamp(private_key: bytes) -> bytes:
    """Clamp a Curve25519 private key per the X25519 specification."""
    clamped = bytearray(private_key)
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    return bytes(clamped)


def _x25519(private_key: bytes, u_coordinate: bytes) -> bytes:
    """RFC 7748 X25519 scalar multiplication (Montgomery ladder).

    Pure Python so the one-time WARP registration needs no crypto dependency;
    the ladder is the standard RFC 7748 reference construction, the same shape
    the dependency-free wgcf-style profile generators use.
    """
    prime = 2**255 - 19
    a24 = 121665
    scalar = int.from_bytes(_x25519_clamp(private_key), "little")
    x_1 = int.from_bytes(u_coordinate, "little")
    x_2, z_2, x_3, z_3 = 1, 0, x_1, 1
    swap = 0
    for bit in range(254, -1, -1):
        bit_value = (scalar >> bit) & 1
        swap ^= bit_value
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = bit_value
        a = (x_2 + z_2) % prime
        aa = (a * a) % prime
        b = (x_2 - z_2) % prime
        bb = (b * b) % prime
        e = (aa - bb) % prime
        c = (x_3 + z_3) % prime
        d = (x_3 - z_3) % prime
        da = (d * a) % prime
        cb = (c * b) % prime
        x_3 = (da + cb) % prime
        x_3 = (x_3 * x_3) % prime
        z_3 = (x_1 * ((da - cb) % prime)) % prime
        z_3 = (z_3 * z_3) % prime
        x_2 = (aa * bb) % prime
        z_2 = (e * ((aa + a24 * e) % prime)) % prime
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    return ((x_2 * pow(z_2, prime - 2, prime)) % prime).to_bytes(32, "little")


def generate_warp_keypair() -> tuple[bytes, bytes]:
    """Return (private_key, public_key) raw bytes for a WARP registration."""
    private_key = secrets.token_bytes(32)
    public_key = _x25519(private_key, (9).to_bytes(32, "little"))
    return private_key, public_key


def _warp_api_request(
    method: str,
    endpoint: str,
    payload: Optional[dict[str, Any]] = None,
    token: Optional[str] = None,
    timeout: float = 30.0,
) -> httpx.Response:
    """One call to Cloudflare's WARP client API (registration and reads)."""
    headers = dict(WARP_API_HEADERS)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.request(
        method,
        WARP_API_BASE + endpoint,
        json=payload,
        headers=headers,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    )


def _warp_retry_after(header_value: Optional[str]) -> float:
    """Pause Cloudflare's registration rate limit asks for, clamped."""
    try:
        wait = float(header_value) if header_value is not None else 0.0
    except ValueError:
        return WARP_RATE_LIMIT_PAUSE
    return max(WARP_RATE_LIMIT_PAUSE, min(wait, WARP_RATE_LIMIT_MAX))


def register_warp_account(state_path: Path, logger: RelayLogger) -> dict[str, Any]:
    """Register a WARP device (or reuse a saved one) and return its details.

    The saved JSON keeps the device id, token and the WireGuard material, so
    restarting the relay never burns a second registration: Cloudflare rate
    limits device creation with 429 + Retry-After, handled here the same way
    opencode2api internal/warp/registrar.go handles it. Delete the state file
    to force a fresh registration.
    """
    if state_path.exists():
        try:
            account = json.loads(state_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise WarpError(
                f"cannot read WARP state file {state_path}: {exc}"
            ) from exc
        required = (
            "id",
            "token",
            "private_key",
            "address_v4",
            "peer_public_key",
            "endpoint",
        )
        if isinstance(account, dict) and all(account.get(key) for key in required):
            logger.info("Reusing WARP device %s from %s", account["id"], state_path)
            return account
        logger.warning(
            "WARP state file %s is incomplete; registering a new device", state_path
        )

    last_error: Optional[str] = None
    for attempt in range(1, WARP_REGISTRATION_ATTEMPTS + 1):
        private_key, public_key = generate_warp_keypair()
        body = dict(WARP_REGISTRATION_BODY)
        body["key"] = base64.b64encode(public_key).decode("ascii")
        try:
            response = _warp_api_request("POST", "/reg", body)
        except httpx.HTTPError as exc:
            last_error = f"transport error: {exc.__class__.__name__}: {exc}"
            logger.warning(
                "WARP registration attempt %d failed: %s", attempt, last_error
            )
            continue
        if response.status_code == 429:
            pause = _warp_retry_after(response.headers.get("Retry-After"))
            logger.warning(
                "WARP registration rate-limited; pausing %.0fs (attempt %d/%d)",
                pause,
                attempt,
                WARP_REGISTRATION_ATTEMPTS,
            )
            time.sleep(pause)
            last_error = "rate limited (429)"
            continue
        if response.status_code not in (200, 201):
            last_error = f"HTTP {response.status_code}: {response.text[:200]}"
            logger.warning(
                "WARP registration attempt %d failed: %s", attempt, last_error
            )
            continue
        created = response.json()
        device_id = str(created.get("id", ""))
        token = str(created.get("token", ""))
        if not device_id or not token:
            raise WarpError("WARP registration response omitted id or token")

        detail = _warp_api_request("GET", f"/reg/{device_id}", token=token)
        if detail.status_code != 200:
            raise WarpError(
                f"cannot fetch WARP device config: HTTP {detail.status_code}"
            )
        device = detail.json()
        try:
            interface = device["config"]["interface"]
            peer = device["config"]["peers"][0]
            account = {
                "id": device_id,
                "token": token,
                "license": str(created.get("account", {}).get("license", "")),
                "private_key": base64.b64encode(private_key).decode("ascii"),
                "address_v4": interface["addresses"]["v4"],
                "address_v6": interface["addresses"].get("v6", ""),
                "peer_public_key": peer["public_key"],
                "endpoint": peer["endpoint"]["host"],
                # The 3 reserved WireGuard header bytes Cloudflare expects in
                # every packet are derived from this device field (base64).
                "client_id": str(device.get("config", {}).get("client_id", "")),
            }
        except (KeyError, IndexError, TypeError) as exc:
            raise WarpError(f"unexpected WARP device config shape: {exc}") from exc

        # Enable WARP for the device, the same PATCH opencode2api sends.
        enabled = _warp_api_request(
            "PATCH", f"/reg/{device_id}", {"warp_enabled": True}, token=token
        )
        if enabled.status_code not in (200, 204):
            logger.warning(
                "WARP device %s created but enabling WARP answered HTTP %d; "
                "the account may stay without an active WARP subscription",
                device_id,
                enabled.status_code,
            )

        try:
            state_path.parent.mkdir(parents=True, exist_ok=True)
            state_path.write_text(
                json.dumps(account, indent=2) + "\n", encoding="utf-8"
            )
            try:
                os.chmod(state_path, 0o600)
            except OSError:
                pass
        except OSError as exc:
            raise WarpError(
                f"cannot write WARP state file {state_path}: {exc}"
            ) from exc
        logger.info("Registered WARP device %s (state: %s)", device_id, state_path)
        return account

    raise WarpError(
        f"WARP registration failed after {WARP_REGISTRATION_ATTEMPTS} attempt(s): "
        f"{last_error}"
    )


def write_warp_config(account: dict[str, Any], config_path: Path) -> None:
    """Write a wgcf-style WireGuard profile for the WARP device.

    The profile is consumable by wg-quick, wireproxy, warp2s5 and every other
    WireGuard runtime, and carries the MTU 1280 WARP profiles are known to
    need.
    """
    address = f"{account['address_v4']}/32"
    if account.get("address_v6"):
        address += f", {account['address_v6']}/128"
    profile = (
        "[Interface]\n"
        f"PrivateKey = {account['private_key']}\n"
        f"Address = {address}\n"
        "DNS = 1.1.1.1, 1.0.0.1\n"
        "MTU = 1280\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {account['peer_public_key']}\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        f"Endpoint = {account['endpoint']}\n"
        "PersistentKeepalive = 25\n"
    )
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(profile, encoding="utf-8")
        try:
            os.chmod(config_path, 0o600)
        except OSError:
            pass
    except OSError as exc:
        raise WarpError(
            f"cannot write WARP WireGuard config {config_path}: {exc}"
        ) from exc


def verify_warp_exit(
    socks5_url: str, verify_url: str, timeout: float
) -> tuple[bool, str]:
    """GET Cloudflare's trace endpoint through the WARP SOCKS5 exit.

    Returns (ok, description); ok is True only when the trace reports
    warp=on or warp=plus, which proves the request really left through WARP.
    """
    try:
        with httpx.Client(
            proxy=socks5_url, timeout=timeout, trust_env=False
        ) as client:
            response = client.get(verify_url, follow_redirects=False)
    except httpx.HTTPError as exc:
        return False, f"trace transport error: {exc.__class__.__name__}: {exc}"
    if response.status_code != 200:
        return False, f"trace answered HTTP {response.status_code}"
    fields: dict[str, str] = {}
    for line in response.text.splitlines():
        key, _, value = line.partition("=")
        if value:
            fields[key.strip()] = value.strip()
    warp_state = fields.get("warp", "off")
    if warp_state not in ("on", "plus"):
        return False, f"trace reports warp={warp_state} (tunnel is not up)"
    return True, f"warp={warp_state} egress {fields.get('ip', '?')}"


# ---------------------------------------------------------------------------
# In-process WARP egress: WireGuard client + userspace TCP/IP + SOCKS5.
#
# Adapted from mpmp666/warp2s5 (https://github.com/mpmp666/warp2s5), a
# pure-Python Cloudflare WARP client that exposes a SOCKS5 proxy from a
# userspace WireGuard tunnel and a userspace IPv4/TCP stack - no root, no
# TUN device, no external binary.  Reduced to what the relay's single WARP
# exit needs: IPv4 TCP only (DNS is resolved on the host; the egress IP the
# upstream sees is the WARP exit either way).  The only new dependency is
# the `cryptography` package (X25519 + ChaCha20-Poly1305); everything else
# is the standard library.
# ---------------------------------------------------------------------------


class _WarpLogger:
    """Adapter so the tunnel components share the relay's RelayLogger."""

    def __init__(self, logger: RelayLogger) -> None:
        self._logger = logger

    def debug(self, message: str, *args: Any) -> None:
        self._logger.debug("warp: " + message, *args)

    def info(self, message: str, *args: Any) -> None:
        self._logger.info("warp: " + message, *args)

    def warning(self, message: str, *args: Any) -> None:
        self._logger.warning("warp: " + message, *args)

    def error(self, message: str, *args: Any) -> None:
        self._logger.error("warp: " + message, *args)


# WireGuard protocol constants (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s), the
# same values the WireGuard whitepaper and wireguard-go use.
WG_CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
WG_IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
WG_LABEL_MAC1 = b"mac1----"

WG_MSG_INITIATION = 1
WG_MSG_RESPONSE = 2
WG_MSG_COOKIE_REPLY = 3
WG_MSG_TRANSPORT = 4

WG_INITIATION_SIZE = 148
WG_RESPONSE_SIZE = 92
WG_TRANSPORT_HEADER = 16

WG_REKEY_AFTER_TIME = 120.0    # initiator rekeys after this many seconds
WG_REJECT_AFTER_TIME = 180.0   # a session is dead after this many seconds
WG_REKEY_TIMEOUT = 5.0         # resend a handshake initiation after this
WG_KEEPALIVE = 25.0            # PersistentKeepalive from the WARP profile
WG_MAX_HANDSHAKE_ATTEMPTS = 12  # 12 * 5s = 60s before the tunnel gives up
WG_REPLAY_WINDOW = 128

_WG_CHAIN_KEY = hashlib.blake2s(WG_CONSTRUCTION).digest()
_WG_INITIAL_HASH = hashlib.blake2s(_WG_CHAIN_KEY + WG_IDENTIFIER).digest()


def _wg_hash(*parts: bytes) -> bytes:
    digest = hashlib.blake2s()
    for part in parts:
        digest.update(part)
    return digest.digest()


def _wg_mac(key: bytes, data: bytes, size: int = 16) -> bytes:
    return hashlib.blake2s(data, key=key, digest_size=size).digest()


def _wg_kdf(key: bytes, data: bytes, count: int) -> list[bytes]:
    """WireGuard's HKDF over BLAKE2s (KDF1/KDF2/KDF3)."""
    prk = hmac.new(key, data, hashlib.blake2s).digest()
    out: list[bytes] = []
    prev = b""
    for index in range(1, count + 1):
        prev = hmac.new(prk, prev + bytes([index]), hashlib.blake2s).digest()
        out.append(prev)
    return out


def _wg_tai64n_now() -> bytes:
    """12-byte TAI64N timestamp, exactly like wireguard-go's tai64n.Now()."""
    now = time.time()
    seconds = int(now)
    nanos = int((now - seconds) * 1_000_000_000)
    return struct.pack("!QI", 0x400000000000000A + seconds, nanos)


def _wg_dh(private_key: Any, peer_public: bytes) -> bytes:
    """One X25519 scalar multiplication against raw public key bytes."""
    return private_key.exchange(X25519PublicKey.from_public_bytes(peer_public))


class _ReplayFilter:
    """Sliding-window replay protection for the 64-bit transport counter."""

    __slots__ = ("highest", "bitmap")

    def __init__(self) -> None:
        self.highest = -1
        self.bitmap = 0

    def check(self, counter: int) -> bool:
        if counter > self.highest:
            shift = counter - self.highest
            self.bitmap = (
                1 if shift >= WG_REPLAY_WINDOW else ((self.bitmap << shift) | 1)
            )
            self.highest = counter
            return True
        delta = self.highest - counter
        if delta >= WG_REPLAY_WINDOW:
            return False
        bit = 1 << delta
        if self.bitmap & bit:
            return False
        self.bitmap |= bit
        return True


class _WarpKeypair:
    """One established WireGuard transport session."""

    __slots__ = (
        "local_index",
        "remote_index",
        "send",
        "recv",
        "send_counter",
        "replay",
        "created",
        "last_send",
        "last_recv",
        "reserved",
    )

    def __init__(
        self,
        local_index: int,
        remote_index: int,
        send_key: bytes,
        recv_key: bytes,
        reserved: bytes,
    ) -> None:
        self.local_index = local_index
        self.remote_index = remote_index
        self.send = ChaCha20Poly1305(send_key)
        self.recv = ChaCha20Poly1305(recv_key)
        self.send_counter = 0
        self.replay = _ReplayFilter()
        self.created = time.monotonic()
        self.last_send = 0.0
        self.last_recv = 0.0
        self.reserved = reserved

    @property
    def age(self) -> float:
        return time.monotonic() - self.created

    def needs_rekey(self) -> bool:
        return self.age > WG_REKEY_AFTER_TIME

    def is_dead(self) -> bool:
        return self.age > WG_REJECT_AFTER_TIME

    def encrypt(self, payload: bytes) -> bytes:
        counter = self.send_counter
        self.send_counter += 1
        # AEAD nonce: 4 zero bytes followed by the little-endian counter.
        # The order matters: the WireGuard spec composes the ChaCha20Poly1305
        # nonce from "32 bits of zeros followed by the 64-bit little-endian
        # value of counter" (wireguard.com/protocol), and wireguard-go writes
        # the counter into nonce[4:] of a zeroed 12-byte nonce (device/send.go
        # RoutineEncryption).  With the counter first every transport packet
        # was encrypted under a nonce the endpoint never accepts: the
        # handshake itself still completes (its AEAD calls all use the
        # all-zero counter-0 nonce, which is identical under either order),
        # but the server silently dropped every transport packet, no data
        # ever crossed the tunnel and the exit verification never saw
        # warp=on - the "[C] never starts" defect.
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
        header = (
            bytes((WG_MSG_TRANSPORT,))
            + self.reserved
            + struct.pack("<IQ", self.remote_index, counter)
        )
        self.last_send = time.monotonic()
        return header + self.send.encrypt(nonce, payload, b"")

    def decrypt(self, packet: bytes) -> Optional[bytes]:
        if len(packet) < WG_TRANSPORT_HEADER + 16:
            return None
        receiver, counter = struct.unpack_from("<IQ", packet, 4)
        if receiver != self.local_index:
            return None
        if not self.replay.check(counter):
            return None
        # Same nonce composition as encrypt(): 4 zero bytes, then the LE64
        # counter (WireGuard spec; wireguard-go receive path writes the
        # counter into nonce[4:] of a zeroed 12-byte nonce).
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", counter)
        try:
            payload = self.recv.decrypt(nonce, packet[WG_TRANSPORT_HEADER:], b"")
        except Exception:
            return None
        self.last_recv = time.monotonic()
        return payload


def _wg_handshake_initiation(
    static_private: Any,
    peer_public: bytes,
    ephemeral: Any,
    reserved: bytes,
    local_index: int,
) -> tuple[bytes, bytes, bytes]:
    """Build a WireGuard handshake initiation (Noise IK, zero preshared key).

    Returns ``(message, chain_key, hash)``; the last two are the Noise state
    the handshake response has to be mixed into.
    """
    chain_key = _WG_CHAIN_KEY
    handshake_hash = _WG_INITIAL_HASH
    raw = serialization.Encoding.Raw
    raw_pub = serialization.PublicFormat.Raw
    ephemeral_public = ephemeral.public_key().public_bytes(raw, raw_pub)
    static_public = static_private.public_key().public_bytes(raw, raw_pub)

    handshake_hash = _wg_hash(handshake_hash, peer_public)      # HASH(h || Spub_r)
    chain_key = _wg_kdf(chain_key, ephemeral_public, 1)[0]      # mix Epub_i
    handshake_hash = _wg_hash(handshake_hash, ephemeral_public)

    chain_key, key = _wg_kdf(chain_key, _wg_dh(ephemeral, peer_public), 2)
    encrypted_static = ChaCha20Poly1305(key).encrypt(
        b"\x00" * 12, static_public, handshake_hash
    )
    handshake_hash = _wg_hash(handshake_hash, encrypted_static)

    chain_key, key = _wg_kdf(chain_key, _wg_dh(static_private, peer_public), 2)
    encrypted_timestamp = ChaCha20Poly1305(key).encrypt(
        b"\x00" * 12, _wg_tai64n_now(), handshake_hash
    )
    handshake_hash = _wg_hash(handshake_hash, encrypted_timestamp)

    message = (
        bytes((WG_MSG_INITIATION,))
        + reserved
        + struct.pack("<I", local_index)
        + ephemeral_public
        + encrypted_static
        + encrypted_timestamp
    )
    message += _wg_mac(_wg_hash(WG_LABEL_MAC1, peer_public), message)
    message += b"\x00" * 16  # mac2
    if len(message) != WG_INITIATION_SIZE:
        raise WarpError("internal error: bad handshake initiation size")
    return message, chain_key, handshake_hash


class _UdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, tunnel: "WireGuardTunnel") -> None:
        self.tunnel = tunnel

    def datagram_received(self, data: bytes, addr: Any) -> None:
        self.tunnel._on_datagram(data, addr)

    def error_received(self, exc: Exception) -> None:
        self.tunnel.log.debug("udp socket error: %s", exc)


class WireGuardTunnel:
    """WireGuard (Noise IKpsk2) client tunnel towards a WARP endpoint.

    Handshake initiations race every configured endpoint (the anycast WARP
    endpoint listens on UDP 2408 plus a handful of alternates); transport
    data goes to the endpoint that actually answered.  Keepalives, rekeying,
    session expiry and handshake retries follow the WireGuard protocol
    timers, the same way wireguard-go and warp2s5 run them.
    """

    def __init__(
        self,
        private_key: bytes,
        peer_public_key: bytes,
        reserved: bytes,
        endpoints: list,
        *,
        keepalive: float = WG_KEEPALIVE,
        queue_size: int = 256,
        logger: Optional[_WarpLogger] = None,
    ) -> None:
        self.static_private = X25519PrivateKey.from_private_bytes(private_key)
        self.static_public = self.static_private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.peer_public = peer_public_key
        self.reserved = (reserved + b"\x00\x00\x00")[:3]
        self.endpoints = list(endpoints)
        self.on_ip: Optional[Callable[[bytes], None]] = None
        self.keepalive = keepalive
        self.queue_size = queue_size
        self.log = logger or _WarpLogger(RelayLogger(False))

        # One UDP socket per address family; handshake initiations race
        # every endpoint on its matching socket and transport data goes to
        # the endpoint that actually answered.  Both proven reference
        # implementations keep such a family pair (warp2s5's _Path objects,
        # opencode2api's simpleBind with the IPv4 socket beside the IPv6
        # one), so a network that only passes one family still handshakes.
        self._transports: dict[int, asyncio.DatagramTransport] = {}
        self._active: Optional[tuple] = None
        self._pending_chain_key: Optional[bytes] = None
        self._pending_hash: Optional[bytes] = None
        self._pending_ephemeral: Any = None
        self._pending_index = 0
        self._pending_sent_at = 0.0
        self._attempts = 0
        self._keypairs: dict = {}
        self._current: Optional[_WarpKeypair] = None
        self._next_index = int.from_bytes(os.urandom(4), "little") | 1
        self._queue: list = []
        self._timer_task: Optional[asyncio.Task] = None
        self._closed = False
        self.handshakes = 0

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        # A family that cannot open (no IPv6 on the host) is simply absent;
        # its candidates are then unreachable, exactly as before v1.6.3.
        for family, local_addr in (
            (socket.AF_INET, ("0.0.0.0", 0)),
            (socket.AF_INET6, ("::", 0)),
        ):
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _UdpProtocol(self), local_addr=local_addr
                )
            except OSError:
                continue
            self._transports[family] = transport
        if not self._transports:
            raise WarpError("cannot open any UDP socket for the WARP tunnel")
        self._timer_task = asyncio.create_task(self._timer_loop())
        self._initiate_handshake()

    async def stop(self) -> None:
        self._closed = True
        if self._timer_task is not None:
            self._timer_task.cancel()
            try:
                await self._timer_task
            except Exception:
                pass
        for transport in self._transports.values():
            transport.close()
        self._transports.clear()

    # ------------------------------------------------------------ handshake
    def _new_index(self) -> int:
        self._next_index = (self._next_index + 1) & 0xFFFFFFFF
        return self._next_index

    def _send_to(self, message: bytes, endpoint: tuple) -> None:
        """Send one datagram to an endpoint through its family's socket."""
        family = socket.AF_INET6 if ":" in endpoint[0] else socket.AF_INET
        transport = self._transports.get(family)
        if transport is None:
            return
        try:
            transport.sendto(message, endpoint)
        except OSError:
            # For example an IPv6 endpoint without an IPv6 route: that
            # candidate simply never answers and the others keep racing.
            self.log.debug("udp send to %s failed", endpoint)

    def _initiate_handshake(self) -> None:
        if self._closed or not self.endpoints or not self._transports:
            return
        self._pending_index = self._new_index()
        self._pending_ephemeral = X25519PrivateKey.generate()
        message, chain_key, handshake_hash = _wg_handshake_initiation(
            self.static_private,
            self.peer_public,
            self._pending_ephemeral,
            self.reserved,
            self._pending_index,
        )
        self._pending_chain_key = chain_key
        self._pending_hash = handshake_hash
        self._pending_sent_at = time.monotonic()
        self._attempts += 1
        for endpoint in self.endpoints:
            self._send_to(message, endpoint)
        self.log.debug(
            "sent handshake initiation #%d (index %d)",
            self._attempts,
            self._pending_index,
        )

    def _consume_response(self, packet: bytes, addr: Any) -> None:
        if self._pending_ephemeral is None or len(packet) != WG_RESPONSE_SIZE:
            return
        sender, receiver = struct.unpack_from("<II", packet, 4)
        if receiver != self._pending_index:
            return
        # mac1 authenticates the responder against our static public key.
        expected_mac1 = _wg_mac(
            _wg_hash(WG_LABEL_MAC1, self.static_public), packet[:-32]
        )
        if not hmac.compare_digest(expected_mac1, packet[-32:-16]):
            self.log.debug("handshake response with bad mac1, ignoring")
            return

        ephemeral = packet[12:44]
        empty = packet[44:60]
        chain = self._pending_chain_key
        handshake_hash = _wg_hash(self._pending_hash, ephemeral)
        chain = _wg_kdf(chain, ephemeral, 1)[0]
        try:
            chain = _wg_kdf(chain, _wg_dh(self._pending_ephemeral, ephemeral), 1)[0]
            chain = _wg_kdf(chain, _wg_dh(self.static_private, ephemeral), 1)[0]
        except ValueError:
            self.log.debug("handshake response contained an invalid ephemeral key")
            return
        chain, tau, key = _wg_kdf(chain, bytes(32), 3)  # zero preshared key
        handshake_hash = _wg_hash(handshake_hash, tau)
        try:
            if ChaCha20Poly1305(key).decrypt(b"\x00" * 12, empty, handshake_hash) != b"":
                return
        except Exception:
            self.log.debug("handshake response failed to authenticate")
            return
        del handshake_hash

        send_key, recv_key = _wg_kdf(chain, b"", 2)
        keypair = _WarpKeypair(
            self._pending_index, sender, send_key, recv_key, self.reserved
        )
        previous = self._current
        self._keypairs[keypair.local_index] = keypair
        self._current = keypair
        # Keep at most the previous session so its late packets still decrypt.
        for index in list(self._keypairs):
            other = self._keypairs[index]
            if other is not previous and other is not keypair:
                del self._keypairs[index]
        self._active = (str(addr[0]), int(addr[1]))
        self._pending_ephemeral = None
        self._attempts = 0
        self.handshakes += 1
        self.log.info(
            "WARP handshake complete via %s - session index %d",
            self._active,
            keypair.local_index,
        )
        self._send_transport(b"")  # confirm the session like every WG client
        self._flush_queue()
        self.ready.set()

    # ----------------------------------------------------------------- data
    def send_ip(self, packet: bytes) -> None:
        """Send one raw IPv4 packet through the tunnel (queues while connecting)."""
        keypair = self._current
        if keypair is None or keypair.is_dead():
            if len(self._queue) < self.queue_size:
                self._queue.append(packet)
            if self._pending_ephemeral is None and not self._closed:
                self._initiate_handshake()
            return
        self._send_transport(packet, keypair)

    def _send_transport(
        self, payload: bytes, keypair: Optional[_WarpKeypair] = None
    ) -> None:
        keypair = keypair or self._current
        if keypair is None or not self._transports:
            return
        message = keypair.encrypt(payload)
        endpoint = self._active
        if endpoint is not None:
            self._send_to(message, endpoint)

    def _flush_queue(self) -> None:
        queue, self._queue = self._queue, []
        for packet in queue:
            self.send_ip(packet)

    def _on_datagram(self, data: bytes, addr: Any) -> None:
        if not data:
            return
        message_type = data[0]
        if message_type == WG_MSG_RESPONSE:
            self._consume_response(data, addr)
        elif message_type == WG_MSG_TRANSPORT:
            self._handle_transport(data, addr)
        elif message_type == WG_MSG_COOKIE_REPLY:
            self.log.warning(
                "WARP endpoint sent a cookie reply (rate limiting); "
                "the handshake will be retried"
            )
        else:
            self.log.debug("ignoring unknown wireguard message type %d", message_type)

    def _handle_transport(self, packet: bytes, addr: Any) -> None:
        receiver = struct.unpack_from("<I", packet, 4)[0]
        keypair = self._keypairs.get(receiver)
        if keypair is None:
            return
        payload = keypair.decrypt(packet)
        if payload is None:
            return
        if self._active is None:
            self._active = (str(addr[0]), int(addr[1]))
        if payload and self.on_ip is not None:
            try:
                self.on_ip(payload)
            except Exception:
                self.log.debug("error while handling a tunnel packet")

    # --------------------------------------------------------------- timers
    async def _timer_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(0.25)
                now = time.monotonic()
                keypair = self._current
                if keypair is not None and keypair.is_dead():
                    self.log.debug("transport session expired, re-handshaking")
                    self._current = None
                    self.ready.clear()
                    keypair = None
                if self._pending_ephemeral is not None:
                    if now - self._pending_sent_at > WG_REKEY_TIMEOUT:
                        if self._attempts >= WG_MAX_HANDSHAKE_ATTEMPTS:
                            self.log.warning(
                                "WARP handshake gave up after %d attempt(s) on "
                                "%d candidate endpoint(s); check whether your "
                                "network allows outbound UDP to Cloudflare on "
                                "IPv4 and IPv6 (ports 2408, 500, 1701, 4500 "
                                "plus the 854-894 alternates)",
                                self._attempts,
                                len(self.endpoints),
                            )
                            self._pending_ephemeral = None
                            self._attempts = 0
                        else:
                            self._initiate_handshake()
                elif keypair is None or keypair.needs_rekey():
                    self._initiate_handshake()
                if self._current is not None and self.keepalive > 0:
                    if (
                        now - max(self._current.last_send, self._current.created)
                        >= self.keepalive
                    ):
                        self._send_transport(b"")
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            self.log.error(
                "wireguard timer loop crashed: %s: %s", exc.__class__.__name__, exc
            )

    @property
    def ready(self) -> asyncio.Event:
        # Lazily created so the tunnel can be constructed off the loop thread.
        if not hasattr(self, "_ready_event"):
            self._ready_event = asyncio.Event()
        return self._ready_event


# ---------------------------------------------------------------------------
# Raw IPv4 / TCP packet helpers (userspace, no sockets involved).
# ---------------------------------------------------------------------------

IPPROTO_ICMP = 1
IPPROTO_TCP = 6

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

TCP_OPT_MSS = 2
TCP_OPT_WINDOW_SCALE = 3

IPV4_HEADER_LEN = 20
TCP_HEADER_LEN = 20
SEQ_MASK = 0xFFFFFFFF


def _ip_checksum(data: bytes) -> int:
    """Internet checksum (RFC 1071) over ``data``."""
    if len(data) & 1:
        data += b"\x00"
    total = 0
    for value in struct.unpack("!%dH" % (len(data) // 2), data):
        total += value
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_pack(src: bytes, dst: bytes, proto: int, payload: bytes) -> bytes:
    """Build an IPv4 packet (DF set; the tunnel MTU keeps packets unfragmented)."""
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        IPV4_HEADER_LEN + len(payload),
        0,
        0x4000,
        64,
        proto,
        0,
        src,
        dst,
    )
    header = header[:10] + struct.pack("!H", _ip_checksum(header)) + header[12:]
    return header + payload


def ipv4_parse(pkt: bytes) -> Optional[tuple]:
    """Parse an IPv4 packet; returns ``(src, dst, proto, payload)`` or None."""
    if len(pkt) < IPV4_HEADER_LEN or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 0x0F) * 4
    if ihl < IPV4_HEADER_LEN or len(pkt) < ihl:
        return None
    total_len = struct.unpack_from("!H", pkt, 2)[0]
    if total_len > len(pkt):
        total_len = len(pkt)
    return pkt[12:16], pkt[16:20], pkt[9], pkt[ihl:total_len]


class TcpSegment(NamedTuple):
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    window: int
    payload: bytes
    options: bytes


def tcp_parse(payload: bytes) -> Optional[TcpSegment]:
    if len(payload) < TCP_HEADER_LEN:
        return None
    sport, dport, seq, ack, offset_flags, window = struct.unpack_from(
        "!HHIIHH", payload, 0
    )
    header_len = (offset_flags >> 12) * 4
    if header_len < TCP_HEADER_LEN or len(payload) < header_len:
        return None
    return TcpSegment(
        sport=sport,
        dport=dport,
        seq=seq,
        ack=ack,
        flags=offset_flags & 0x01FF,
        window=window,
        payload=payload[header_len:],
        options=payload[TCP_HEADER_LEN:header_len],
    )


def tcp_pack(
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    src_ip: bytes,
    dst_ip: bytes,
    payload: bytes = b"",
    options: bytes = b"",
) -> bytes:
    if len(options) % 4:
        options += b"\x00" * (4 - len(options) % 4)
    offset = (TCP_HEADER_LEN + len(options)) // 4
    header = struct.pack(
        "!HHIIHHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        (offset << 12) | (flags & 0x01FF),
        window & 0xFFFF,
        0,
        0,
    )
    segment = header + options + payload
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, IPPROTO_TCP, len(segment))
    csum = _ip_checksum(pseudo + segment)
    return segment[:16] + struct.pack("!H", csum) + segment[18:]


def parse_tcp_options(options: bytes) -> dict:
    """Decode the TCP options we care about (MSS / window scale)."""
    out: dict = {}
    i = 0
    end = len(options)
    while i < end:
        kind = options[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= end:
            break
        length = options[i + 1]
        if length < 2 or i + length > end:
            break
        body = options[i + 2 : i + length]
        if kind == TCP_OPT_MSS and len(body) == 2:
            out["mss"] = struct.unpack("!H", body)[0]
        elif kind == TCP_OPT_WINDOW_SCALE and len(body) == 1:
            out["wscale"] = body[0]
        i += length
    return out


def build_tcp_options(mss: Optional[int] = None, wscale: Optional[int] = None) -> bytes:
    opts = b""
    if mss is not None:
        opts += struct.pack("!BBH", TCP_OPT_MSS, 4, mss)
    if wscale is not None:
        opts += struct.pack("!BBB", TCP_OPT_WINDOW_SCALE, 3, wscale)
    return opts


def ipv4_to_bytes(addr: str) -> bytes:
    return bytes(int(part) for part in addr.split("."))


def bytes_to_ipv4(addr: bytes) -> str:
    return ".".join(str(byte) for byte in addr)


# ---------------------------------------------------------------------------
# Userspace client TCP over the tunnel: handshake, sliding send window,
# congestion window, retransmission, out-of-order reassembly, zero window
# probing and half close, driven from one asyncio timer (warp2s5 ipstack).
# ---------------------------------------------------------------------------

TCP_TIMER_INTERVAL = 0.02
TCP_MAX_OOO_SEGMENTS = 64

TCP_CLOSED = "CLOSED"
TCP_SYN_SENT = "SYN_SENT"
TCP_ESTABLISHED = "ESTABLISHED"
TCP_FIN_WAIT_1 = "FIN_WAIT_1"
TCP_FIN_WAIT_2 = "FIN_WAIT_2"
TCP_CLOSE_WAIT = "CLOSE_WAIT"
TCP_LAST_ACK = "LAST_ACK"


def _seq_lt(a: int, b: int) -> bool:
    return ((a - b) & SEQ_MASK) >= 0x80000000


def _seq_le(a: int, b: int) -> bool:
    return a == b or _seq_lt(a, b)


def _seq_gt(a: int, b: int) -> bool:
    return _seq_lt(b, a)


def _seq_ge(a: int, b: int) -> bool:
    return not _seq_lt(a, b)


class _SentSegment:
    __slots__ = ("seq", "flags", "payload", "first_sent", "last_sent", "retries", "end")

    def __init__(self, seq: int, flags: int, payload: bytes, now: float) -> None:
        self.seq = seq
        self.flags = flags
        self.payload = payload
        self.first_sent = now
        self.last_sent = now
        self.retries = 0
        self.end = (
            seq + len(payload) + (1 if flags & (TCP_SYN | TCP_FIN) else 0)
        ) & SEQ_MASK


class TcpConnection:
    """A client side TCP connection living inside the WARP tunnel."""

    RX_BUFFER = 1 << 20       # receive buffer we advertise (window scaled)
    MY_WSCALE = 7             # window scale we announce
    IDLE_TIMEOUT = 600.0
    CLOSE_TIMEOUT = 5.0
    MAX_RETRIES = 12

    def __init__(
        self, stack: "WarpIPStack", dst_ip: str, dst_port: int, src_port: int
    ) -> None:
        self.stack = stack
        self.dst_ip = dst_ip
        self.dst_ip_b = ipv4_to_bytes(dst_ip)
        self.dst_port = dst_port
        self.src_port = src_port

        self.state = TCP_CLOSED
        self.iss = struct.unpack("<I", os.urandom(4))[0]
        self.snd_una = self.iss
        self.snd_nxt = self.iss
        self.snd_wnd = 65535
        self.rcv_nxt = 0
        self.peer_mss = 1220
        self.peer_wscale = 0
        self.cwnd = 10 * 1220
        self.ssthresh = 1 << 30
        self.srtt: Optional[float] = None
        self.rttvar: Optional[float] = None
        self.rto = 1.0
        self.backoff = 1.0

        self.unacked: list = []
        self.ooo: dict = {}
        self.rx = bytearray()
        self._rx_event = asyncio.Event()
        self._tx_event = asyncio.Event()
        self._connected = asyncio.Event()
        self._closed_event = asyncio.Event()
        self._error: Optional[BaseException] = None
        self._eof = False
        self._peer_fin = False
        self._fin_sent = False
        self._fin_acked = False
        self._dup_acks = 0
        self._send_lock = asyncio.Lock()
        self.started = time.monotonic()
        self.last_activity = self.started
        self.bytes_sent = 0
        self.bytes_received = 0
        self.retransmits = 0

    # -------------------------------------------------------------- helpers
    @property
    def key(self) -> tuple:
        return (self.dst_ip, self.dst_port, self.src_port)

    @property
    def closed(self) -> bool:
        return self.state == TCP_CLOSED

    def _fail(self, exc: BaseException) -> None:
        if self._error is None:
            self._error = exc
        self._rx_event.set()
        self._tx_event.set()
        self._connected.set()

    def _advertised_window(self) -> int:
        free = max(0, self.RX_BUFFER - len(self.rx))
        return min(0xFFFF, free >> self.MY_WSCALE)

    def _flight(self) -> int:
        return (self.snd_nxt - self.snd_una) & SEQ_MASK

    def _emit(
        self,
        seq: int,
        flags: int,
        payload: bytes = b"",
        options: bytes = b"",
        window: Optional[int] = None,
    ) -> None:
        window = self._advertised_window() if window is None else window
        segment = tcp_pack(
            self.src_port,
            self.dst_port,
            seq,
            self.rcv_nxt,
            flags,
            window,
            self.stack.local_ip_bytes,
            self.dst_ip_b,
            payload,
            options,
        )
        self.stack._send_tcp(self.dst_ip_b, segment)
        self.last_activity = time.monotonic()
        if payload or flags & (TCP_SYN | TCP_FIN):
            now = self.last_activity
            record = _SentSegment(seq, flags, payload, now)
            self.unacked.append(record)
            self.snd_nxt = record.end
            if payload:
                self.bytes_sent += len(payload)

    def _retransmit(self, record: _SentSegment, now: float) -> None:
        segment = tcp_pack(
            self.src_port,
            self.dst_port,
            record.seq,
            self.rcv_nxt,
            record.flags,
            self._advertised_window(),
            self.stack.local_ip_bytes,
            self.dst_ip_b,
            record.payload,
        )
        self.stack._send_tcp(self.dst_ip_b, segment)
        record.last_sent = now
        record.retries += 1
        self.retransmits += 1
        self.backoff = min(self.backoff * 2, 32.0)

    # -------------------------------------------------------------- connect
    async def connect(self, timeout: float = 10.0) -> "TcpConnection":
        self.state = TCP_SYN_SENT
        options = build_tcp_options(mss=self.stack.mss, wscale=self.MY_WSCALE)
        self._emit(self.iss, TCP_SYN, options=options)
        try:
            await asyncio.wait_for(self._connected.wait(), timeout)
        except asyncio.TimeoutError:
            self._fail(TimeoutError(f"connect to {self.dst_ip}:{self.dst_port} timed out"))
            raise
        if self._error is not None:
            raise self._error
        return self

    # ----------------------------------------------------------------- data
    async def send(self, data: bytes) -> None:
        if not data:
            return
        view = memoryview(data)
        offset = 0
        last_probe = 0.0
        async with self._send_lock:
            while offset < len(view):
                if self._error is not None:
                    raise self._error
                if self.state in (TCP_CLOSED, TCP_FIN_WAIT_2, TCP_LAST_ACK):
                    raise ConnectionError("connection is closing")
                allowed = min(self.cwnd, max(self.snd_wnd, 0)) - self._flight()
                if allowed <= 0:
                    now = time.monotonic()
                    if self.snd_wnd <= 0 and now - last_probe > 1.0:
                        # zero window probe: send a single byte past the window
                        self._emit(self.snd_nxt, TCP_ACK | TCP_PSH, bytes(view[offset : offset + 1]))
                        offset += 1
                        last_probe = now
                        continue
                    await self._wait_tx_space()
                    continue
                chunk = view[offset : offset + min(allowed, self.peer_mss)]
                self._emit(self.snd_nxt, TCP_ACK | TCP_PSH, bytes(chunk))
                offset += len(chunk)

    async def _wait_tx_space(self) -> None:
        self._tx_event.clear()
        try:
            await asyncio.wait_for(self._tx_event.wait(), 0.5)
        except asyncio.TimeoutError:
            pass

    async def recv(self, max_bytes: int = 65536) -> bytes:
        while True:
            if self.rx:
                data = bytes(self.rx[:max_bytes])
                del self.rx[: len(data)]
                return data
            if self._error is not None:
                raise self._error
            if self._eof:
                return b""
            self._rx_event.clear()
            await self._rx_event.wait()

    async def close(self) -> None:
        """Graceful close: send FIN and wait (briefly) for the peer's FIN."""
        if self.state == TCP_CLOSED:
            return
        if self._error is not None:
            self.abort()
            return
        if not self._fin_sent:
            self._fin_sent = True
            if self.state in (TCP_ESTABLISHED, TCP_FIN_WAIT_1):
                self._emit(self.snd_nxt, TCP_ACK | TCP_FIN)
                self.state = TCP_FIN_WAIT_1
            elif self.state == TCP_CLOSE_WAIT:
                self._emit(self.snd_nxt, TCP_ACK | TCP_FIN)
                self.state = TCP_LAST_ACK
        deadline = time.monotonic() + self.CLOSE_TIMEOUT
        while time.monotonic() < deadline:
            self._maybe_closed()
            if self._fin_acked and self._peer_fin:
                break
            if self._error is not None:
                break
            self._closed_event.clear()
            try:
                await asyncio.wait_for(self._closed_event.wait(), 0.2)
            except asyncio.TimeoutError:
                pass
        self._teardown()

    def _maybe_closed(self) -> None:
        if self._fin_sent and self._fin_acked and self._peer_fin:
            self._closed_event.set()

    def abort(self, exc: Optional[BaseException] = None) -> None:
        """Hard close - send RST when the connection was established."""
        if exc is not None and self._error is None:
            self._error = exc
        if self.state not in (TCP_CLOSED, TCP_SYN_SENT):
            try:
                self._emit(self.snd_nxt, TCP_ACK | TCP_RST)
            except Exception:
                pass
        self._teardown()

    def _teardown(self) -> None:
        self.state = TCP_CLOSED
        self.unacked.clear()
        self.ooo.clear()
        self.stack._forget(self)
        self._rx_event.set()
        self._tx_event.set()
        self._connected.set()
        self._closed_event.set()

    # ------------------------------------------------------ inbound packets
    def _on_segment(self, seg: TcpSegment) -> None:
        now = time.monotonic()
        self.last_activity = now
        if self.state == TCP_CLOSED:
            return

        if seg.flags & TCP_RST:
            self._fail(
                ConnectionResetError(f"{self.dst_ip}:{self.dst_port} reset the connection")
            )
            self._teardown()
            return

        if seg.flags & TCP_ACK:
            self._handle_ack(seg, now)

        if seg.flags & TCP_SYN and self.state == TCP_SYN_SENT:
            self._handle_syn_ack(seg)
            return

        if self.state == TCP_SYN_SENT:
            return

        payload = seg.payload
        fin = bool(seg.flags & TCP_FIN)
        if payload:
            self._handle_data(seg.seq, payload, fin)
        elif fin:
            self._handle_fin(seg.seq)

        if payload or fin or (seg.flags & (TCP_SYN | TCP_FIN)):
            self._send_ack()

    def _handle_syn_ack(self, seg: TcpSegment) -> None:
        if not (seg.flags & TCP_ACK) or _seq_gt(seg.ack, self.snd_nxt):
            return
        options = parse_tcp_options(seg.options)
        self.peer_mss = max(256, min(options.get("mss", 536), self.stack.mss))
        self.peer_wscale = min(options.get("wscale", 0), 14)
        self.snd_wnd = seg.window << self.peer_wscale
        self.rcv_nxt = (seg.seq + 1) & SEQ_MASK
        self.snd_una = seg.ack
        self.state = TCP_ESTABLISHED
        # our SYN is acknowledged now
        self.unacked = [
            record for record in self.unacked if _seq_gt(record.end, self.snd_una)
        ]
        self.cwnd = min(self.cwnd, 10 * self.peer_mss)
        self._emit(self.snd_nxt, TCP_ACK)
        self._connected.set()
        self._tx_event.set()

    def _handle_ack(self, seg: TcpSegment, now: float) -> None:
        ack = seg.ack
        if _seq_gt(ack, self.snd_nxt):
            return  # invalid ack, ignore
        if _seq_gt(ack, self.snd_una):
            newly_acked = (ack - self.snd_una) & SEQ_MASK
            # RTT sampling (Karn's algorithm: only never-retransmitted segments)
            while self.unacked and _seq_le(self.unacked[0].end, ack):
                record = self.unacked.pop(0)
                if record.retries == 0:
                    sample = now - record.first_sent
                    if self.srtt is None:
                        self.srtt, self.rttvar = sample, sample / 2
                    else:
                        self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - sample)
                        self.srtt = 0.875 * self.srtt + 0.125 * sample
                    self.rto = min(6.0, max(0.2, self.srtt + 4 * self.rttvar))
            if self.unacked and _seq_gt(ack, self.unacked[0].seq):
                # partial ack: trim the head segment
                head = self.unacked[0]
                delta = (ack - head.seq) & SEQ_MASK
                if delta < len(head.payload):
                    head.payload = head.payload[delta:]
                    head.seq = ack
                    head.end = (head.seq + len(head.payload)) & SEQ_MASK
            self.snd_una = ack
            self.backoff = 1.0
            self._dup_acks = 0
            # congestion control
            if self.cwnd < self.ssthresh:
                self.cwnd += newly_acked
            else:
                self.cwnd += max(1, (self.peer_mss * newly_acked) // max(self.cwnd, 1))
            self.cwnd = min(self.cwnd, 1 << 20)
            self._tx_event.set()
            if self._fin_sent and _seq_ge(self.snd_una, self.snd_nxt):
                self._fin_acked = True
                if self.state == TCP_FIN_WAIT_1:
                    self.state = TCP_FIN_WAIT_2
                self._maybe_closed()
        elif ack == self.snd_una and not seg.payload and not (seg.flags & (TCP_SYN | TCP_FIN)):
            self._dup_acks += 1
            if self._dup_acks == 3 and self.unacked:
                # fast retransmit
                self.ssthresh = max(self.cwnd // 2, 2 * self.peer_mss)
                self.cwnd = self.ssthresh + 3 * self.peer_mss
                self._retransmit(self.unacked[0], now)
        self.snd_wnd = seg.window << self.peer_wscale
        if self.snd_wnd > 0:
            self._tx_event.set()

    def _handle_data(self, seq: int, payload: bytes, fin: bool) -> None:
        if seq == self.rcv_nxt:
            self._deliver(payload, fin)
            self._drain_ooo()
        elif _seq_lt(seq, self.rcv_nxt):
            # overlapping retransmission: keep only the new tail
            offset = (self.rcv_nxt - seq) & SEQ_MASK
            if offset < len(payload):
                self._deliver(payload[offset:], fin)
                self._drain_ooo()
        else:
            if len(self.ooo) < TCP_MAX_OOO_SEGMENTS:
                self.ooo[seq] = (payload, fin)

    def _deliver(self, payload: bytes, fin: bool) -> None:
        if payload:
            self.rx += payload
            self.bytes_received += len(payload)
            self.rcv_nxt = (self.rcv_nxt + len(payload)) & SEQ_MASK
            self._rx_event.set()
        if fin:
            self.rcv_nxt = (self.rcv_nxt + 1) & SEQ_MASK
            self._peer_fin = True
            self._eof = True
            self._rx_event.set()
            if not self._fin_sent and self.state == TCP_ESTABLISHED:
                self.state = TCP_CLOSE_WAIT
            self._maybe_closed()

    def _handle_fin(self, seq: int) -> None:
        if seq == self.rcv_nxt:
            self._deliver(b"", True)
            self._drain_ooo()
        elif _seq_gt(seq, self.rcv_nxt):
            if len(self.ooo) < TCP_MAX_OOO_SEGMENTS:
                self.ooo[seq] = (b"", True)

    def _drain_ooo(self) -> None:
        progressed = True
        while progressed:
            progressed = False
            entry = self.ooo.pop(self.rcv_nxt, None)
            if entry is not None:
                self._deliver(entry[0], entry[1])
                progressed = True

    def _send_ack(self) -> None:
        self._emit(self.snd_nxt, TCP_ACK)

    # --------------------------------------------------------------- timers
    def poke(self, now: float) -> None:
        """A fresh tunnel appeared: retransmit immediately instead of backing off."""
        self.backoff = 1.0
        self.rto = min(self.rto, 1.0)
        if self.cwnd < 4 * self.peer_mss:
            self.cwnd = 4 * self.peer_mss
        if self.unacked:
            self._retransmit(self.unacked[0], now)
            self.last_activity = now

    def _on_timer(self, now: float) -> None:
        if self.state == TCP_CLOSED:
            return
        if self.state == TCP_SYN_SENT:
            if now - self.started > 30:
                self._fail(TimeoutError("connect timed out"))
            elif self.unacked and now - self.unacked[0].last_sent > min(2.0, self.rto):
                self._retransmit(self.unacked[0], now)
                if self.unacked[0].retries > self.MAX_RETRIES:
                    self._fail(
                        TimeoutError(f"no response from {self.dst_ip}:{self.dst_port}")
                    )
            return

        if self.unacked:
            head = self.unacked[0]
            if now - head.last_sent > min(self.rto * self.backoff, 8.0):
                self.ssthresh = max(self.cwnd // 2, 2 * self.peer_mss)
                self.cwnd = self.peer_mss
                self._retransmit(head, now)
                if head.retries > self.MAX_RETRIES:
                    self._fail(TimeoutError("too many retransmissions"))

        if self._fin_sent and not self._fin_acked and self.unacked:
            if now - self.unacked[0].last_sent > 8.0:
                self._closed_event.set()

        if now - self.last_activity > self.IDLE_TIMEOUT:
            self._fail(TimeoutError("connection idle for too long"))
            self.abort()

        if self._error is not None:
            self._teardown()

    def _on_icmp_unreachable(self) -> None:
        self._fail(ConnectionError(f"{self.dst_ip} is unreachable"))
        self.abort()


class WarpIPStack:
    """Minimal userspace IPv4/TCP endpoint on top of the WARP tunnel."""

    def __init__(
        self,
        tunnel: WireGuardTunnel,
        local_ip: str,
        *,
        mtu: int = 1280,
        logger: Optional[_WarpLogger] = None,
    ) -> None:
        self.tunnel = tunnel
        self.local_ip = local_ip
        self.local_ip_bytes = ipv4_to_bytes(local_ip)
        self.mtu = mtu
        self.mss = mtu - 40
        self.tcp: dict = {}
        self._port_counter = 20000 + (os.getpid() % 20000)
        self._timer_task: Optional[asyncio.Task] = None
        self._closed = False
        self.log = logger or _WarpLogger(RelayLogger(False))

    def start(self) -> None:
        self.tunnel.on_ip = self._on_ip
        self._timer_task = asyncio.create_task(self._timer_loop())

    async def stop(self) -> None:
        self._closed = True
        if self._timer_task is not None:
            self._timer_task.cancel()
            try:
                await self._timer_task
            except Exception:
                pass
        for conn in list(self.tcp.values()):
            conn.abort()

    def poke_all(self) -> None:
        """Kick every stalled TCP connection (called when the tunnel reconnects)."""
        now = time.monotonic()
        for conn in list(self.tcp.values()):
            try:
                conn.poke(now)
            except Exception:
                pass

    def _next_port(self) -> int:
        used = {key[2] for key in self.tcp}
        for _ in range(60000):
            self._port_counter += 1
            if self._port_counter > 65000:
                self._port_counter = 20000
            if self._port_counter not in used:
                return self._port_counter
        raise RuntimeError("no free source port")

    def _forget(self, conn: TcpConnection) -> None:
        self.tcp.pop(conn.key, None)

    def _send_tcp(self, dst_ip: bytes, segment: bytes) -> None:
        packet = ipv4_pack(self.local_ip_bytes, dst_ip, IPPROTO_TCP, segment)
        self.tunnel.send_ip(packet)

    # -------------------------------------------------------------- inbound
    def _on_ip(self, raw: bytes) -> None:
        parsed = ipv4_parse(raw)
        if parsed is None:
            return
        src, _dst, proto, payload = parsed
        if proto == IPPROTO_TCP:
            self._on_tcp(src, payload)
        elif proto == IPPROTO_ICMP:
            self._on_icmp(payload)

    def _on_tcp(self, src: bytes, payload: bytes) -> None:
        seg = tcp_parse(payload)
        if seg is None:
            return
        src_ip = bytes_to_ipv4(src)
        conn = self.tcp.get((src_ip, seg.sport, seg.dport))
        if conn is None:
            # nothing listening: tell the peer to go away
            if not seg.flags & TCP_RST:
                reset = tcp_pack(
                    seg.dport,
                    seg.sport,
                    seg.ack if seg.flags & TCP_ACK else 0,
                    (seg.seq + len(seg.payload) + (1 if seg.flags & TCP_SYN else 0))
                    & SEQ_MASK,
                    TCP_RST | (TCP_ACK if seg.flags & TCP_ACK else 0),
                    0,
                    self.local_ip_bytes,
                    src,
                )
                self._send_tcp(src, reset)
            return
        try:
            conn._on_segment(seg)
        except Exception:
            self.log.debug("error while handling a TCP segment")

    def _on_icmp(self, payload: bytes) -> None:
        # destination unreachable: fail the matching TCP connection fast
        if len(payload) < 8 or payload[0] != 3 or len(payload) < 8 + IPV4_HEADER_LEN + 8:
            return
        inner = ipv4_parse(payload[8:])
        if inner is None or inner[2] != IPPROTO_TCP:
            return
        seg = tcp_parse(inner[3])
        if seg is None:
            return
        conn = self.tcp.get((bytes_to_ipv4(inner[1]), seg.dport, seg.sport))
        if conn is not None:
            conn._on_icmp_unreachable()

    # ------------------------------------------------------------- outbound
    async def tcp_connect(self, ip: str, port: int, timeout: float = 10.0) -> TcpConnection:
        if self._closed:
            raise RuntimeError("stack is closed")
        conn = TcpConnection(self, ip, port, self._next_port())
        self.tcp[conn.key] = conn
        try:
            await conn.connect(timeout)
        except BaseException:
            conn._teardown()
            raise
        return conn

    async def _timer_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(TCP_TIMER_INTERVAL)
                now = time.monotonic()
                for conn in list(self.tcp.values()):
                    if conn.state == TCP_CLOSED:
                        continue
                    try:
                        conn._on_timer(now)
                    except Exception:
                        self.log.debug("connection timer failed")
        except asyncio.CancelledError:
            pass


class Socks5Server:
    """asyncio SOCKS5 (RFC 1928) server bridged onto the userspace TCP stack.

    Only CONNECT is implemented (what httpx/socksio uses); UDP ASSOCIATE is
    answered with "command not supported".  Hostnames are resolved on the
    host, so the tunnel only carries the TCP stream itself.
    """

    def __init__(
        self,
        stack: WarpIPStack,
        host: str,
        port: int,
        *,
        connect_timeout: float = 15.0,
        logger: Optional[_WarpLogger] = None,
    ) -> None:
        self.stack = stack
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.log = logger or _WarpLogger(RelayLogger(False))
        self._server: Optional[asyncio.AbstractServer] = None
        self.active = 0
        self.total = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        self.log.info("built-in SOCKS5 listening on %s:%d", self.host, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connection: Optional[TcpConnection] = None
        target = "?"
        try:
            header = await reader.readexactly(2)
            if header[0] != 5:
                return
            await reader.readexactly(header[1])
            writer.write(bytes((5, 0x00)))
            await writer.drain()

            request = await reader.readexactly(4)
            command, atyp = request[1], request[3]
            if atyp == 0x01:
                host = ".".join(str(byte) for byte in await reader.readexactly(4))
            elif atyp == 0x03:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode("utf-8", "replace")
            else:
                await self._reply(writer, 0x08)
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            target = f"{host}:{port}"
            if command != 0x01:
                await self._reply(writer, 0x07)
                return

            address = await self._resolve(host)
            if address is None:
                await self._reply(writer, 0x04)
                return
            try:
                connection = await self.stack.tcp_connect(
                    address, port, timeout=self.connect_timeout
                )
            except TimeoutError:
                await self._reply(writer, 0x06)
                return
            except (ConnectionRefusedError, ConnectionResetError):
                await self._reply(writer, 0x05)
                return
            except (OSError, ConnectionError):
                self.log.debug("CONNECT %s failed", target)
                await self._reply(writer, 0x03)
                return

            await self._reply(writer, 0x00)
            self.active += 1
            self.total += 1
            self.log.debug("CONNECT %s", target)
            await self._relay(reader, writer, connection)
        except (ConnectionResetError, BrokenPipeError, asyncio.IncompleteReadError):
            pass
        except Exception as exc:
            self.log.debug("unexpected SOCKS5 error for %s: %s", target, exc)
        finally:
            if connection is not None:
                connection.abort()
                self.active = max(0, self.active - 1)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _resolve(self, host: str) -> Optional[str]:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            return host
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                host, None, family=socket.AF_INET, type=socket.SOCK_STREAM
            )
        except OSError:
            return None
        if not infos:
            return None
        return str(infos[0][4][0])

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, code: int) -> None:
        writer.write(bytes((5, code, 0x00, 0x01)) + b"\x00\x00\x00\x00" + b"\x00\x00")
        try:
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass

    async def _relay(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        connection: TcpConnection,
    ) -> None:
        async def upstream() -> None:
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    await connection.send(data)
            finally:
                await connection.close()

        async def downstream() -> None:
            while True:
                data = await connection.recv(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()

        tasks = [asyncio.create_task(upstream()), asyncio.create_task(downstream())]
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            for task in list(done) + list(pending):
                try:
                    task.exception()
                except Exception:
                    pass
        finally:
            connection.abort()


# ---------------------------------------------------------------------------
# Built-in WARP runtime glue.
# ---------------------------------------------------------------------------


def parse_socks5_endpoint(url: str) -> tuple:
    """Extract (host, port) from a socks5://host:port endpoint URL."""
    parsed = urlparse(url.strip())
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 25344
    return host, port


def warp_reserved_from_client_id(client_id: str) -> bytes:
    """The 3 reserved WireGuard header bytes, from the device client_id."""
    try:
        raw = base64.b64decode(client_id)
    except Exception:
        return b"\x00\x00\x00"
    return (raw + b"\x00\x00\x00")[:3]


def resolve_warp_endpoints(endpoint: str) -> list:
    """Turn the device endpoint into (ip, port) candidates to race.

    Candidates are resolved over BOTH address families and the IPv6 anycast
    endpoints go first, the way warp2s5 (which measured the IPv6 WARP
    endpoints as the more stable ones and orders its candidates
    accordingly) and opencode2api (preferIPv6Endpoints in
    internal/warp/exit.go plus the fallbackEndpoints list in
    internal/warp/registrar.go) build theirs: a network that filters
    outbound UDP to Cloudflare's IPv4 WARP ranges usually still answers the
    IPv6 candidates, which is exactly the "handshake gave up after N
    attempt(s)" case the previous IPv4-only candidate set could never
    survive.
    """
    host = "engage.cloudflareclient.com"
    first_port = 2408
    if endpoint:
        text = endpoint.strip()
        host_text, separator, port_text = text.rpartition(":")
        if separator and port_text.isdigit():
            host_text = host_text.strip("[]")
            if host_text:
                host = host_text
            first_port = int(port_text)

    candidates = [host] + [h for h in WARP_FALLBACK_ENDPOINTS if h != host]
    v6_addresses: list = []
    v4_addresses: list = []
    for candidate in candidates:
        try:
            infos = socket.getaddrinfo(candidate, None, type=socket.SOCK_DGRAM)
        except OSError:
            continue
        for info in infos:
            family = info[0]
            address = str(info[4][0])
            if family == socket.AF_INET6:
                if address not in v6_addresses:
                    v6_addresses.append(address)
            elif family == socket.AF_INET:
                if address not in v4_addresses:
                    v4_addresses.append(address)

    # IPv6 first, then IPv4; two anycast addresses per family bound the
    # per-attempt traffic the way opencode2api bounds its candidate list.
    addresses = v6_addresses[:2] + v4_addresses[:2]
    if not addresses:
        addresses = [host]

    ports: list = [first_port]
    for port in WARP_FALLBACK_PORTS:
        if port not in ports:
            ports.append(port)

    endpoints: list = []
    # Port-major order, the way warp2s5 orders its scan candidates: every
    # resolved address (IPv6 first, then IPv4) on the first port, then every
    # address on the next, so a filter that passes one port on any anycast
    # address still answers.
    for port in ports:
        for address in addresses:
            endpoints.append((address, port))
            if len(endpoints) >= WARP_MAX_ENDPOINTS:
                return endpoints
    return endpoints


def refresh_warp_client_id(
    account: dict, state_path: Path, logger: RelayLogger
) -> dict:
    """Make sure the account carries the client_id the reserved bytes need.

    Devices registered by older relay versions (v1.5) saved no client_id; the
    GET /reg/{id} device answer has it, so fetch and persist it once instead
    of burning a fresh registration.
    """
    if account.get("client_id"):
        return account
    token = str(account.get("token", ""))
    device_id = str(account.get("id", ""))
    if not token or not device_id:
        logger.warning(
            "WARP state has no client_id and no token to refresh it; "
            "the tunnel will send zero reserved header bytes"
        )
        return account
    detail = _warp_api_request("GET", f"/reg/{device_id}", token=token)
    client_id = ""
    if detail.status_code == 200:
        try:
            client_id = str(detail.json().get("config", {}).get("client_id", ""))
        except ValueError:
            client_id = ""
    if not client_id:
        logger.warning(
            "could not refresh the WARP client_id (HTTP %d); the tunnel will "
            "send zero reserved header bytes",
            detail.status_code,
        )
        return account
    account = dict(account)
    account["client_id"] = client_id
    try:
        state_path.write_text(json.dumps(account, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(state_path, 0o600)
        except OSError:
            pass
    except OSError as exc:
        logger.warning("could not update the WARP state file with client_id: %s", exc)
    logger.info("Refreshed WARP client_id from the device API")
    return account


class BuiltinWarpProxy:
    """The WARP egress fully in-process, on its own asyncio loop thread.

    Owns the WireGuard tunnel, the userspace TCP stack and the SOCKS5
    listener that the relay's upstream clients (httpx) connect to.  Fails
    soft at startup: any bootstrap error is surfaced through ``error`` and
    WarpManager turns it into a fail-closed WarpError.
    """

    def __init__(
        self,
        account: dict,
        socks5_host: str,
        socks5_port: int,
        logger: RelayLogger,
        *,
        connect_timeout: float = 15.0,
        mtu: int = 1280,
    ) -> None:
        self.account = account
        self.socks5_host = socks5_host
        self.socks5_port = socks5_port
        self.connect_timeout = connect_timeout
        self.mtu = mtu
        self.log = _WarpLogger(logger)
        self.error: Optional[str] = None
        self._thread: Optional[threading.Thread] = None
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._tunnel: Optional[WireGuardTunnel] = None
        self._stack: Optional[WarpIPStack] = None
        self._socks5: Optional[Socks5Server] = None

    @property
    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self._run, name="exa-warp-builtin", daemon=True
        )
        self._thread.start()

    @staticmethod
    async def _shutdown_components(
        tunnel: Optional[WireGuardTunnel],
        stack: Optional[WarpIPStack],
        socks5: Optional[Socks5Server],
    ) -> None:
        for closer in (socks5, stack, tunnel):
            if closer is None:
                continue
            try:
                result = closer.stop()
                if asyncio.iscoroutine(result):
                    await result
            except Exception:
                pass

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            loop.run_until_complete(self._bootstrap())
            loop.run_forever()
        except Exception as exc:
            self.error = "%s: %s" % (exc.__class__.__name__, exc)
            self.log.error("built-in WARP tunnel failed: %s", self.error)
            # The bootstrap may have failed half-way (for example on the
            # SOCKS5 bind); close whatever already came up - the WireGuard
            # UDP socket, the timer tasks - so nothing outlives the thread
            # and a later retry can bind the same port again.
            tunnel, stack, socks5 = self._tunnel, self._stack, self._socks5
            self._tunnel = self._stack = self._socks5 = None
            try:
                loop.run_until_complete(
                    self._shutdown_components(tunnel, stack, socks5)
                )
            except Exception:
                pass
        finally:
            try:
                loop.close()
            except Exception:
                pass

    async def _bootstrap(self) -> None:
        private_key = base64.b64decode(str(self.account["private_key"]))
        peer_public_key = base64.b64decode(str(self.account["peer_public_key"]))
        reserved = warp_reserved_from_client_id(str(self.account.get("client_id", "")))
        if not reserved or reserved == b"\x00\x00\x00":
            self.log.warning(
                "WARP device has no usable client_id; sending zero reserved "
                "header bytes (handshakes may be refused)"
            )
        endpoints = resolve_warp_endpoints(str(self.account.get("endpoint", "")))
        if not endpoints:
            raise WarpError("cannot resolve any WARP endpoint address")
        self.log.info(
            "built-in WARP tunnel: %d candidate endpoint(s), reserved bytes %s",
            len(endpoints),
            reserved.hex(),
        )
        tunnel = WireGuardTunnel(
            private_key, peer_public_key, reserved, endpoints, logger=self.log
        )
        stack = WarpIPStack(
            tunnel, str(self.account["address_v4"]), mtu=self.mtu, logger=self.log
        )
        socks5 = Socks5Server(
            stack,
            self.socks5_host,
            self.socks5_port,
            connect_timeout=self.connect_timeout,
            logger=self.log,
        )
        self._tunnel, self._stack, self._socks5 = tunnel, stack, socks5
        stack.start()
        await tunnel.start()
        await socks5.start()

    def stop(self) -> None:
        loop = self._loop
        tunnel, stack, socks5 = self._tunnel, self._stack, self._socks5
        self._tunnel = self._stack = self._socks5 = None
        if loop is not None and loop.is_running():
            future = asyncio.run_coroutine_threadsafe(
                self._shutdown_components(tunnel, stack, socks5), loop
            )
            try:
                future.result(timeout=5.0)
            except Exception:
                pass
            loop.call_soon_threadsafe(loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None


class WarpManager:
    """Owns the WARP egress lifecycle: account, profile, helper, verification.

    Mirrors the jobs opencode2api keeps in internal/warp (device registration,
    exit verification, an exit pool) reduced to the single exit this relay
    needs: register once, write a WireGuard profile, run the tunnel (the
    built-in pure-Python runtime by default, an external helper binary when
    warp_helper names one), and verify the exit before the route is trusted.
    """

    def __init__(self, config: dict[str, Any], logger: RelayLogger) -> None:
        self.config = config
        self.logger = logger
        self._process: Optional[subprocess.Popen] = None
        self._builtin: Optional[BuiltinWarpProxy] = None

    @property
    def socks5_url(self) -> str:
        return str(self.config["warp_socks5"]).strip()

    def ensure_ready(self) -> str:
        """Bring the WARP egress up and return its SOCKS5 proxy URL.

        Fails closed: a WARP route that cannot prove warp=on is worse than no
        route, because the whole point of the mode is a Cloudflare-clean
        egress.
        """
        socks5_url = self.socks5_url
        if (
            self._process is None
            and self._builtin is None
            and bool(self.config["warp_spawn"])
        ):
            self._start_helper()
        timeout = float(self.config["warp_startup_timeout"])
        deadline = time.monotonic() + timeout
        while True:
            if self._builtin is not None:
                if self._builtin.error:
                    raise WarpError(
                        "built-in WARP tunnel failed: %s" % self._builtin.error
                    )
                if not self._builtin.is_alive:
                    raise WarpError(
                        "built-in WARP tunnel thread exited unexpectedly"
                    )
            ok, description = verify_warp_exit(
                socks5_url, str(self.config["warp_verify_url"]), timeout=15.0
            )
            if ok:
                self.logger.info(
                    "WARP exit verified: %s via %s", description, socks5_url
                )
                return socks5_url
            if not bool(self.config["warp_spawn"]):
                raise WarpError(
                    f"WARP exit {socks5_url} is not usable: {description}"
                )
            if self._process is not None and self._process.poll() is not None:
                raise WarpError(
                    f"WARP helper exited with code {self._process.returncode}; "
                    f"check {self.config['warp_config_file']} and whether your "
                    "network allows outbound UDP to Cloudflare (port 2408)"
                )
            if time.monotonic() >= deadline:
                raise WarpError(
                    f"WARP exit {socks5_url} did not come up within "
                    f"{timeout:.0f}s: {description}"
                )
            time.sleep(1.0)

    @staticmethod
    def _prefer_builtin(helper: str) -> bool:
        """True when no external helper binary should be spawned.

        "builtin" (the new default) always uses the in-process tunnel.  The
        legacy default "wireproxy" falls back to the built-in tunnel when the
        binary is not installed instead of failing the relay; naming a real
        helper path still spawns it exactly as in v1.5.
        """
        if not helper or helper.lower() in {"builtin", "internal", "python"}:
            return True
        if helper.lower() == "wireproxy" and shutil.which(helper) is None:
            return True
        return False

    def _start_builtin(self) -> None:
        """Bring up the pure-Python WARP tunnel (WireGuard + TCP + SOCKS5)."""
        if self._builtin is not None:
            if self._builtin.error or not self._builtin.is_alive:
                # A previous bring-up failed (its bootstrap raised or the
                # thread died): stop it so its SOCKS5 port is released and
                # this call actually starts a fresh tunnel instead of
                # crashing on the still-bound address.
                self._builtin.stop()
                self._builtin = None
            else:
                return
        if not CRYPTOGRAPHY_AVAILABLE:
            raise WarpError(
                "the built-in WARP tunnel needs the cryptography package "
                "(X25519 and ChaCha20-Poly1305). Install it with: "
                "python -m pip install cryptography"
            )
        state_path = Path(str(self.config["warp_state_file"])).expanduser()
        account = register_warp_account(state_path, self.logger)
        account = refresh_warp_client_id(account, state_path, self.logger)
        # The WireGuard profile is still written for wg-quick/wireproxy style
        # runtimes and for debugging; the built-in tunnel does not need it.
        write_warp_config(
            account, Path(str(self.config["warp_config_file"])).expanduser()
        )
        host, port = parse_socks5_endpoint(self.socks5_url)
        proxy = BuiltinWarpProxy(account, host, port, self.logger)
        proxy.start()
        self._builtin = proxy
        self.logger.info(
            "Starting built-in WARP tunnel (userspace WireGuard + TCP + "
            "SOCKS5) on %s:%d",
            host,
            port,
        )

    def _start_helper(self) -> None:
        helper = str(self.config["warp_helper"]).strip()
        if self._prefer_builtin(helper):
            self._start_builtin()
            return
        account = register_warp_account(
            Path(str(self.config["warp_state_file"])).expanduser(), self.logger
        )
        config_path = Path(str(self.config["warp_config_file"])).expanduser()
        write_warp_config(account, config_path)
        helper = str(self.config["warp_helper"]).strip()
        if os.sep not in helper and "/" not in helper:
            resolved = shutil.which(helper)
            if resolved is None:
                raise WarpError(
                    f"WARP helper '{helper}' was not found on PATH. Install a "
                    "userspace WireGuard-to-SOCKS5 runtime (wireproxy: "
                    "https://github.com/windtf/wireproxy) or set warp_helper to "
                    "its binary path; alternatively run any WARP SOCKS5 runtime "
                    "yourself and set warp_spawn=false with warp_socks5 "
                    "pointing at its endpoint."
                )
            helper = resolved
        elif not (os.path.isfile(helper) and os.access(helper, os.X_OK)):
            raise WarpError(f"WARP helper '{helper}' is not an executable file")
        self.logger.info("Starting WARP helper: %s -c %s", helper, config_path)
        try:
            self._process = subprocess.Popen(
                [helper, "-c", str(config_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise WarpError(
                f"cannot start WARP helper '{helper}': {exc}"
            ) from exc

    def close(self) -> None:
        """Stop the external helper process and/or the built-in tunnel."""
        process = self._process
        self._process = None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass
            self.logger.info("WARP helper stopped")
        proxy = self._builtin
        self._builtin = None
        if proxy is not None:
            proxy.stop()
            self.logger.info("built-in WARP tunnel stopped")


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
    if args.warp is not None:
        config["warp_enabled"] = args.warp
    if args.warp_helper is not None:
        config["warp_helper"] = args.warp_helper
    if args.warp_socks5 is not None:
        config["warp_socks5"] = args.warp_socks5
    if args.warp_register:
        # Operation mode, not a stored setting: register the WARP device and
        # write the WireGuard profile, then exit (handled in main()).
        config["warp_register"] = True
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
        "--warp",
        dest="warp",
        action="store_true",
        help="Route upstream traffic through a Cloudflare WARP egress (the "
        "opencode2api approach): register a WARP device, write a WireGuard "
        "profile and run the built-in userspace tunnel (no external helper)",
    )
    parser.add_argument(
        "--no-warp",
        dest="warp",
        action="store_false",
        help="Disable the WARP egress route",
    )
    parser.set_defaults(warp=None)
    parser.add_argument(
        "--warp-helper",
        help="WARP helper binary (default: the built-in pure-Python tunnel; "
        "set a wireproxy-style executable to spawn it instead)",
    )
    parser.add_argument(
        "--warp-socks5",
        help="SOCKS5 endpoint of the WARP helper "
        "(default socks5://127.0.0.1:25344)",
    )
    parser.add_argument(
        "--warp-register",
        action="store_true",
        help="Register the WARP device and write the WireGuard profile, "
        "then exit",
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
        warp_manager: Optional[WarpManager] = None,
    ) -> None:
        self.relay = relay
        self.config = config
        self.logger = logger
        self.server = server
        self.server_thread = server_thread
        # Kept so a foxyproxy toggle rebuilds the routes with the same live
        # WARP egress instead of starting a second helper.  When main() had
        # none to give (warp_enabled off at startup), the panel owns one for
        # its whole lifetime: a throwaway manager per [C] keypress leaked a
        # bound SOCKS5 listener on every failed bring-up.
        if warp_manager is None:
            warp_manager = WarpManager(config, logger)
        self.warp_manager = warp_manager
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
        # [C] bring-up state: the WARP egress (registration, tunnel
        # handshakes, exit verification) can block for the whole
        # warp_startup_timeout, so the toggle runs on its own daemon
        # thread; _warp_busy keeps a second [C] from stacking another
        # bring-up on top and the panel shows "starting..." meanwhile.
        self._warp_busy = False
        self._warp_new_value: Optional[bool] = None
        self._warp_thread: Optional[threading.Thread] = None
        # Set when the panel loop exits, so a toggle still in flight does
        # not touch the relay after main() has closed it.
        self._tui_closed = False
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
            if self._warp_busy and self._warp_new_value:
                # The bring-up worker has not swapped the routes yet; show
                # the pending state instead of the still-off config values.
                starting = self._label("starting")
                cloudflare = starting
                warp = starting
            else:
                cloudflare = on if self.config["cloudflare_fingerprint"] else off
                warp = on if self.config["warp_enabled"] else off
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
                    f"🛡 warp: {warp}   🦊 foxyproxy: {foxyproxy}   🔑 key: {api_key}   "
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
        # collect_routes -> WarpManager.ensure_ready blocks until the WARP
        # exit is verified (tunnel handshakes, trace polling) or the whole
        # warp_startup_timeout elapses.  Running that on the key-reader
        # thread froze every hotkey for the entire window (the reported
        # "handshake gave up after 12 attempt(s)" followed by a dead
        # panel), so the bring-up now runs on a daemon worker thread, the
        # same way [P] runs the probe; the key loop keeps answering keys.
        with self._lock:
            if self._warp_busy:
                self.logger.warning(
                    "cloudflare+warp toggle is still in progress; "
                    "press C again after it finishes"
                )
                return
            new_value = not bool(self.config["cloudflare_fingerprint"])
            self._warp_busy = True
            self._warp_new_value = new_value
            self._dirty = True  # repaint the panel with the pending state
        self._warp_thread = threading.Thread(
            target=self._cloudflare_worker, name="exa-warp-toggle", daemon=True
        )
        self._warp_thread.start()

    def _cloudflare_worker(self) -> None:
        new_value = bool(self._warp_new_value)
        try:
            with self._lock:
                trial = dict(self.config)
                trial["cloudflare_fingerprint"] = new_value
                trial["warp_enabled"] = new_value
                if new_value:
                    # The two fingerprints are mutually exclusive header sets.
                    trial["opencode_fingerprint"] = False
            try:
                routes = collect_routes(trial, self.logger, self.warp_manager)
            except (ConfigError, WarpError) as exc:
                self.logger.error("cloudflare+warp toggle failed: %s", exc)
                return
            with self._lock:
                if self._tui_closed:
                    # The panel loop has exited and main() is shutting the
                    # relay down; do not swap routes into a closed relay.
                    return
                self.config["cloudflare_fingerprint"] = new_value
                self.config["warp_enabled"] = new_value
                if new_value:
                    self.config["opencode_fingerprint"] = False
            self.relay.set_routes(routes)
            self.logger.info(
                "cloudflare+warp -> %s, %d route(s) active",
                "on" if new_value else "off",
                len(routes),
            )
        except Exception as exc:  # never kill the worker from the TUI
            self.logger.error(
                "cloudflare+warp toggle crashed: %s: %s",
                exc.__class__.__name__,
                exc,
            )
        finally:
            with self._lock:
                self._warp_busy = False
                self._warp_new_value = None
                self._dirty = True  # repaint the final state

    def _toggle_foxyproxy(self) -> None:
        with self._lock:
            new_value = not bool(self.config["foxyproxy_enabled"])
            trial = dict(self.config)
            trial["foxyproxy_enabled"] = new_value
        try:
            routes = collect_routes(trial, self.logger, self.warp_manager)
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
            with self._lock:
                self._tui_closed = True
                warp_busy = self._warp_busy
            if warp_busy:
                self.logger.info(
                    "cloudflare+warp toggle still in progress; it will be "
                    "abandoned during shutdown"
                )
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

    if config.get("warp_register"):
        # One-shot mode: register the WARP device and write the WireGuard
        # profile, then exit without spawning the helper.
        try:
            account = register_warp_account(
                Path(str(config["warp_state_file"])).expanduser(), logger
            )
            write_warp_config(
                account, Path(str(config["warp_config_file"])).expanduser()
            )
        except WarpError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2
        logger.info(
            "WARP device %s ready, profile written: %s",
            account["id"],
            config["warp_config_file"],
        )
        return 0

    # One WarpManager for the whole process lifetime.  The TUI's [C] toggle
    # reuses it, so a failed bring-up is retried against the same live egress
    # instead of every keypress starting a fresh BuiltinWarpProxy whose SOCKS5
    # listener either leaks (holding warp_socks5 until quit) or crashes the
    # next press with "[Errno 10048] error while attempting to bind on
    # address ('127.0.0.1', 25344)".
    warp_manager = WarpManager(config, logger)
    try:
        routes = collect_routes(config, logger, warp_manager)
        relay = ExaMcpRelay(config, routes, logger)
    except (ConfigError, WarpError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        if warp_manager is not None:
            warp_manager.close()
        return 2

    if config["probe"]:
        # Non-interactive probe mode: console output, exactly as before.
        try:
            return run_probes(relay, config, logger)
        finally:
            relay.close()
            if warp_manager is not None:
                warp_manager.close()

    host, port = parse_listen(str(config["listen"]))
    try:
        server = RelayHTTPServer((host, port), RelayHandler)
    except OSError as exc:
        print("error: cannot listen on %s: %s" % (config["listen"], exc), file=sys.stderr)
        relay.close()
        if warp_manager is not None:
            warp_manager.close()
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
            tui = PanelTui(
                relay, config, logger, server, server_thread, warp_manager
            )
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
        if warp_manager is not None:
            warp_manager.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
