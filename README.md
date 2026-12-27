# exa-search-limits-bypass

Local HTTP relay for the hosted Exa MCP endpoint (`https://mcp.exa.ai/mcp`).
It provides:

- a route pool with retries, failover, and exit rotation;
- FoxyProxy JSON import, HTTP/SOCKS5 proxy routes, and routing modes;
- free anonymous Cloudflare WARP with automatic fresh-device rotation;
- optional OpenCode and Cloudflare browser fingerprints;
- MCP probe mode using the same retry and rotation path as normal traffic;
- an interactive TUI (and a non-TUI mode) for live control.

## Requirements

- Python 3.10 or newer.
- Pinned Python packages: `httpx[socks]==0.29.0` (which includes
  `socksio==1.0.0`) and `cryptography==50.0.2` for the built-in WARP tunnel
  (`cryptography==46.0.3` on Windows, which still ships win32 and win_arm64
  wheels).

```sh
python -m pip install "httpx[socks]==0.29.0" "cryptography==50.0.2"
# Windows: python -m pip install "httpx[socks]==0.29.0" "cryptography==46.0.3"
```

## Quick start

Run the relay from the project directory. By default it creates or reads
`exa-proxy.config.json` next to the script and listens on `127.0.0.1:8947`.

```powershell
python exa-search-limits-bypass.py
```

Use another configuration file with `--config PATH`. Press `H` in the TUI for
all hotkeys, `Q` to quit, and `S` to stop a running probe.

Probe the real upstream through the standard retry/rotation path:

```powershell
python exa-search-limits-bypass.py --probe --probe-count 5 --no-tui
```

## OpenCode integration over MCP

This relay exposes a Streamable HTTP MCP endpoint at
`http://127.0.0.1:8947/mcp`. Use it in OpenCode V2 as a remote MCP server
instead of OpenCode's built-in Exa web search.

### 1. Start the relay

Start the relay with the routing mode you want and leave it running. For
example, through a FoxyProxy export without WARP:

```powershell
python exa-search-limits-bypass.py --foxyproxy-only --foxyproxy "C:\path\to\foxy.json"
```

### 2. Add the MCP server to OpenCode V2

Edit the project config (`opencode.jsonc` or `.opencode/opencode.jsonc`) or
the global config (`~/.config/opencode/opencode.jsonc`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "exa-relay": {
        "type": "remote",
        "url": "http://127.0.0.1:8947/mcp",
        "oauth": false,
        "protocol": "legacy"
      }
    }
  },
  "websearch": false
}
```

What the fields do:

- `mcp.servers` is the OpenCode V2 shape. Do not use the deprecated V1
  `mcp.<name>` layout.
- `type: "remote"` and `url` point OpenCode at the local relay.
- `oauth: false` disables OAuth because the local relay does not require it.
- `protocol: "legacy"` uses classic MCP `initialize` (protocol version
  `2025-11-25`), which the hosted Exa MCP server supports. Without it, newer
  OpenCode builds may probe the newer server/discover flow first.
- `websearch: false` disables OpenCode's built-in web search providers
  (including its standard Exa provider), so the model uses the relay MCP tools
  instead. Omit this line if you want both built-in search and MCP available.

The config is watched and applied live. Use `/reload` in OpenCode to force a
full reload; a restart is not required.

An alternative is the CLI command:

```powershell
opencode mcp add exa-relay --url http://127.0.0.1:8947/mcp --global
```

Then edit the generated config to add `"oauth": false` and
`"protocol": "legacy"`, because the CLI currently has no flags for those two
fields.

### 3. Verify the connection

```powershell
opencode mcp list
```

The server should show as connected. Tools are normalized by OpenCode as
`<server>_<tool>`, for example `exa-relay_web_search_exa` and
`exa-relay_web_fetch_exa` (keyless free-tier tools). If the model still calls
the built-in search provider, confirm `"websearch": false` is at the top level
of the active OpenCode config.

Relay notes for OpenCode:

- If the relay `listen` address or port is changed, update the MCP `url` to
  match, for example `http://127.0.0.1:19000/mcp`.
- With `oauth: false`, pass an Exa API key explicitly if you need one. Either
  set `exa_api_key` in the relay config or add a header to the MCP entry:

```json
"headers": {
  "x-api-key": "{env:EXA_API_KEY}"
}
```

- Keep `use_native_ip` disabled when your network is blocked by Exa's WAF; use
  FoxyProxy or another non-blocked exit instead.
- OpenCode `websearch` has an independent per-IP limit on the hosted Exa MCP
  free tier (about 2 requests per second and 50 `tools/call` requests per day
  per IP). Exa reports the limit as HTTP 429 or inside an HTTP 200 MCP tool
  result (`isError: true`, `_meta["ai.exa/rateLimited"]: true`); both forms
  cool the route down for `rate_limit_cooldown_seconds` and fail over to the
  next ready route within the same request. Spread load across independent
  FoxyProxy exits or supply an Exa API key for higher limits.

## FoxyProxy usage

The relay reads FoxyProxy Standard JSON exports. Supported input shapes are a
root JSON array, a `proxies` array, and a FoxyProxy `data` array. Active
HTTP, HTTPS, SOCKS5, and SOCKS5h entries become separate routes in the pool.
Inactive entries and unsupported proxy types are skipped. Credentials are
copied into the internal proxy URL and are redacted in logs.

### Configure FoxyProxy

In the relay config:

```json
{
  "routing_mode": "foxyproxy_only",
  "foxyproxy_paths": [
    "C:/path/to/foxy.json"
  ]
}
```

Or pass files on the command line (repeat `--foxyproxy` for more than one
file):

```powershell
python exa-search-limits-bypass.py --routing-mode foxyproxy_only --foxyproxy "C:\path\to\foxy.json"
python exa-search-limits-bypass.py --foxyproxy-warp --foxyproxy "C:\path\to\foxy.json"
```

`--no-foxyproxy` disables FoxyProxy routes in `auto` mode.

### Routing modes

| Mode | CLI shortcut | Behavior |
| --- | --- | --- |
| `auto` | default | Uses manual `foxyproxy_enabled`, `use_native_ip`, and `warp_enabled` flags. |
| `foxyproxy_warp` | `--foxyproxy-warp` | Mode 1: FoxyProxy routes and one anonymous WARP route in the same pool with failover and retry. Native IP is disabled. |
| `foxyproxy_only` | `--foxyproxy-only` | Mode 2: FoxyProxy routes only. Native IP and WARP are disabled and WARP is never started. |

Preset modes disable the native-IP route and require at least one configured
FoxyProxy JSON file with at least one active HTTP or SOCKS5 proxy.

Mode 1 is a route pool, not a protocol-level chain. The current WARP
implementation is WireGuard over UDP, while local proxies such as mozvpn
exported through FoxyProxy provide TCP HTTP/SOCKS5 CONNECT only, so WARP
traffic cannot be tunnelled through that local proxy. In mode 1 the WARP
route and FoxyProxy routes are independent exits: if WARP is refused by Exa,
that request fails over to FoxyProxy; WARP rotation is only triggered by
failures of the WARP route.

### FoxyProxy hotkey in the TUI

Press `A` in the TUI to open a console prompt:

```text
FoxyProxy JSON file path (empty to cancel):
```

- The path can be typed or pasted. Surrounding single or double quotes are
  stripped, so terminal drag-and-drop paths with spaces work.
- `~` and environment variables (for example `%TEMP%` on Windows or `$HOME`
  on POSIX) are expanded.
- The relay checks that the file exists and parses it as FoxyProxy JSON.
  Missing files, invalid JSON, and files without active HTTP/SOCKS5 proxies
  print an error and reprompt.
- Empty input, EOF, or Ctrl+C cancels the prompt.
- A valid path is appended to `foxyproxy_paths` at runtime (duplicates are not
  added), committed by a worker thread, and routes are rebuilt live.
- In `auto` mode adding a file also enables FoxyProxy. Preset modes stay as
  they are, so `foxyproxy_only` and `foxyproxy_warp` keep their meaning.
- The path is runtime-only and is not written back to the config file. Add it
  to `foxyproxy_paths` or use `--foxyproxy PATH` to make it persistent.
- If another route change is still running, the prompt reports that and does
  not start a second change.

Other relevant TUI keys: `X` toggles FoxyProxy on or off using the configured
paths, `M` cycles `auto -> foxyproxy_warp -> foxyproxy_only -> auto`, `C`
toggles Cloudflare fingerprint and WARP, `F` toggles OpenCode fingerprint,
`V` toggles verbose logging, `P` starts a probe, and `S` stops it.

## Cloudflare WARP notes

WARP support uses only the free anonymous device registration path. No
Cloudflare account, login, Exa API key, or OAuth is used for WARP itself.

- The built-in WARP helper is a pure-Python WireGuard tunnel with a local
  SOCKS5 listener (`socks5://127.0.0.1:25344` by default). It tries fallback
  Cloudflare endpoints and UDP ports, then verifies `warp=on` using the trace
  URL before adding the WARP route to the active pool.
- Generated state files `exa-warp.account.json` and `exa-warp.conf` contain
  the anonymous device credentials. Keep them private and do not commit them.
  If the tunnel repeatedly times out during handshake, stop the relay, back up
  and remove those local state files, and start again; the relay will register
  a fresh anonymous device. No Cloudflare account is involved.
- Defaults are unlimited: `attempts: 0` and `warp_rotation_attempts: 0` mean
  retries and fresh anonymous WARP registrations continue until a positive
  answer arrives or the caller stops. Set finite values to bound a run.
  `warp_rotate` is enabled by default and can be disabled with
  `--no-warp-rotate`.
- Each WARP rotation registers a new anonymous device, restarts the tunnel,
  verifies the exit, and retries the refused request. A failed rotation or
  tunnel bring-up restores the previous state file and tunnel. Registration
  HTTP 429 responses are retried using their `Retry-After` value.
- Mode 1 combines WARP and FoxyProxy in one pool. WARP failures trigger exit
  rotation, while FoxyProxy failures are retried through normal backoff or
  return the real upstream answer without consuming WARP registrations. Mode
  2 (`foxyproxy_only`) never starts WARP at all.
- WARP rotation is not a guaranteed bypass of Exa's WAF. Exa currently blocks
  Cloudflare-owned egress networks (ASN 13335) and some regions with HTTP 403
  Cloudflare block pages. On such networks every fresh WARP exit can stay
  blocked; with unlimited defaults the relay then rotates and retries
  indefinitely. Use a non-blocked FoxyProxy exit in `foxyproxy_only` mode, or
  an authenticated Exa API key/OAuth path when allowed by Exa's regional
  policy. Reference discussions: `exa-labs/exa-mcp-server` issues `#414` and
  `#446`, and Exa MCP docs on keyless IPv4 access.
- Exa can return its free-tier rate limit inside an HTTP 200 MCP tool result
  (`isError: true`, `_meta["ai.exa/rateLimited"]: true`) as well as HTTP 429.
  With `auto_failover` enabled, the route is cooled down for
  `rate_limit_cooldown_seconds` and the same request fails over to the next
  ready route; a WARP route rotates its exit instead. If every route is cooling
  down, the real upstream answer is returned without hanging.
- Probe mode uses the same `perform()` retry and rotation path as relayed
  requests, and classifies HTTP 200 tool-level rate limits as `limited`. With
  unlimited defaults a probe against a fully blocked path will keep rotating;
  stop it with `S` in the TUI or Ctrl+C in the console, or set a finite
  `--warp-rotation-attempts` value.

## Docker, Compose and CI

The project ships a lightweight Alpine Dockerfile, a Compose stack, and a GitHub Actions workflow. The image uses the digest-pinned `python:3.15.1-alpine3.24` base, installs only the pinned dependencies (`httpx[socks]==0.29.0` and `cryptography==50.0.2`), runs as non-root user `app` (uid/gid `1000`), persists state under `/data`, and stops gracefully on `SIGTERM`.

### Docker image

Pull the published image or build it locally:

```sh
docker pull ghcr.io/dev3haven/exa-search-limits-bypass:1.2.0
docker build -t ghcr.io/dev3haven/exa-search-limits-bypass:1.2.0 .
```

The image tag matches the published GitHub Container Registry image release
version, while the relay script inside reports its own `RELAY_VERSION`
independently. `docker compose up` pulls the published image; pass `--build` to
use a local build with the same tag.

The image exposes port `8947` and declares `/data` as a volume. The entrypoint is `python -u /app/exa-search-limits-bypass.py` with `--no-tui` by default.

### Docker Compose

Start the relay with the default configuration:

```sh
docker compose up -d --build
docker compose logs -f
docker compose ps
docker compose down
```

By default the relay listens on host `127.0.0.1:8947` and container `0.0.0.0:8947` and is available to OpenCode at `http://127.0.0.1:8947/mcp`. The stack mounts `./data:/data`:

- `data/foxyproxy.json` is an empty file included with the project. It is accepted without errors by the script (`Loaded 0 proxies from /data/foxyproxy.json`) and leaves the native route active in `auto` mode.
- `data/exa-proxy.config.json` is generated in the mounted volume on first start and used by the script on every start. It is rewritten with the effective settings after environment overrides are applied, so the config in the volume always matches the running container configuration.
- WARP runtime state (`exa-warp.account.json` and `exa-warp.conf` once WARP is enabled) is also stored under `/data`.

FoxyProxy is disabled by default (`EXA_RELAY_FOXYPROXY_ENABLED=false`, `EXA_RELAY_ROUTING_MODE=auto`, `EXA_RELAY_USE_NATIVE_IP=true`). To use FoxyProxy, put a FoxyProxy Standard JSON export at `./data/foxyproxy.json` and either:

- enable it together with the native route in `auto` mode: `EXA_RELAY_FOXYPROXY_ENABLED=true`; or
- select a preset mode with `EXA_RELAY_ROUTING_MODE=foxyproxy_only` (FoxyProxy routes only) or `EXA_RELAY_ROUTING_MODE=foxyproxy_warp` (FoxyProxy plus anonymous WARP routes). Preset modes disable the native IP route and require at least one active HTTP or SOCKS5 proxy in the file.

All script configuration keys are exposed in `compose.yaml` as `EXA_RELAY_<UPPER_KEY>` environment variables with their default values, for example `EXA_RELAY_LISTEN`, `EXA_RELAY_TARGET`, `EXA_RELAY_ROUTING_MODE`, `EXA_RELAY_USE_NATIVE_IP`, `EXA_RELAY_FOXYPROXY_ENABLED`, `EXA_RELAY_FOXYPROXY_PATHS`, `EXA_RELAY_USER_AGENT`, `EXA_RELAY_USER_AGENTS`, `EXA_RELAY_ATTEMPTS`, `EXA_RELAY_RETRY_STATUSES`, `EXA_RELAY_AUTO_FAILOVER`, `EXA_RELAY_RATE_LIMIT_COOLDOWN_SECONDS`, `EXA_RELAY_WARP_ENABLED`, `EXA_RELAY_WARP_ROTATE`, `EXA_RELAY_WARP_ROTATION_ATTEMPTS`, `EXA_RELAY_PROBE_COUNT`, and `EXA_RELAY_VERBOSE`. Every entry is written as `${EXA_RELAY_<KEY>:-<default>}`, so any value can be overridden from the host environment or a `.env` file while keeping the default visible in the Compose file. Nullable settings (`EXA_RELAY_USER_AGENT_FILE`, `EXA_RELAY_OPENCODE_USER_AGENT`, `EXA_RELAY_EXA_API_KEY`) accept an empty value and are stored as `null` in the config.

Useful Compose overrides:

```sh
EXA_RELAY_FOXYPROXY_ENABLED=true docker compose up -d --build
EXA_RELAY_ROUTING_MODE=foxyproxy_only EXA_RELAY_WARP_ENABLED=false docker compose up -d --build
EXA_RELAY_PORT=19000 EXA_RELAY_BIND_ADDRESS=127.0.0.1 docker compose up -d
```

Other container settings include `read_only: true`, a small `/tmp` tmpfs, `cap_drop: ALL`, `no-new-privileges`, `init`, `pids_limit: 256`, a TCP healthcheck on `EXA_RELAY_LISTEN`, `stop_grace_period: 15s`, and bounded `json-file` logging. The container user can be changed with `EXA_RELAY_UID` and `EXA_RELAY_GID` if the mounted `./data` directory is owned by another uid/gid. Because the root filesystem is read-only, runtime files are written only to `/data` and `/tmp`.

### GitHub Actions CI

`.github/workflows/ci.yml` runs on pushes to `main` and `release/**`, version tags, pull requests, published releases, and manual dispatch:

- `build-windows`, `build-linux-glibc`, and `build-linux-musl` build standalone Nuitka executables for Windows (`windows-x86_64`, `windows-x86`, `windows-arm64`), glibc Linux (`linux-x86_64`, `linux-x86`, `linux-armv8`, `linux-armv9`), and musl Linux (the same four targets). Every job runs natively: Windows on `windows-2025` or `windows-11-arm`, Linux inside pinned `python:3.15.1-slim-trixie` or `python:3.15.1-alpine3.24` containers on `ubuntu-24.04` or `ubuntu-24.04-arm`. No QEMU is used. Each binary is smoke-tested with `--help` and uploaded as an artifact named `exa-search-limits-bypass-<target>-<libc-tag>[.exe]` (`glibc2.41-ubuntu26.04`, `musl1.2.6-alpine3.24`, or `ucrt-win10`).
- `docker` builds the image natively per platform (`linux/amd64` on `ubuntu-24.04`, `linux/arm64` on `ubuntu-24.04-arm`) and pushes each image by digest on non-PR events; `docker-manifest` merges the digests into one multi-architecture manifest published to `ghcr.io/<owner>/<repo>` with branch, PR, semver, release-version (`release/x.x.x` or `release/x.x.x.x` becomes `x.x.x` or `x.x.x.x`), and SHA tags plus SBOM and provenance.
- `compose-smoke` checks Python syntax and `docker compose config --quiet`, starts the stack, waits for the container to become healthy, verifies that `data/exa-proxy.config.json` is created as valid JSON, prints logs, and always tears the stack down.
- `release-assets` verifies that all 11 portable binaries are present before attaching them to the GitHub release on tag pushes, published releases, or a manual dispatch with `release_tag`.

Every Docker image is pinned to an exact version and digest, including the Buildx builder image, and all actions are pinned to exact versions. Pull requests validate every build without pushing images or attaching release assets.

## Configuration reference

The default config is created next to the script as `exa-proxy.config.json`.
Frequently used keys:

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `127.0.0.1:8947` | Local relay listen address; OpenCode MCP URL uses this host and port. |
| `target` | `https://mcp.exa.ai` | Upstream Exa MCP base URL. |
| `routing_mode` | `auto` | `auto`, `foxyproxy_warp`, or `foxyproxy_only`. |
| `use_native_ip` | `true` | Direct native route in `auto` mode. |
| `foxyproxy_enabled` | `false` | Manual FoxyProxy switch in `auto` mode. |
| `foxyproxy_paths` | `[]` | FoxyProxy JSON files to load. |
| `warp_enabled` | `false` | Manual WARP switch in `auto` mode. |
| `warp_rotate` | `true` | Rotate to a fresh anonymous WARP device on WARP failures. |
| `warp_rotation_attempts` | `0` | WARP rotation budget; `0` means unlimited. |
| `attempts` | `0` | Upstream attempt budget; `0` means unlimited. |
| `auto_failover` | `true` | Fail over refused routes and Exa free MCP rate limits to another ready route. |
| `rate_limit_cooldown_seconds` | `60.0` | Seconds a route is parked after Exa reports its free MCP rate limit; `0` disables the cooldown while keeping same-request failover. |
| `retry_statuses` | `[429, 500, 502, 503, 504]` | Statuses retried through the standard path. |
| `retry_methods` | `[GET, HEAD, POST, OPTIONS]` | Methods eligible for response retries; POST is required for MCP. |
| `probe_count` | `50` | Number of `web_search_exa` calls in probe mode. |
| `probe_delay_seconds` | `1.0` | Delay between probe calls. |
| `exa_api_key` | `null` | Optional Exa API key forwarded upstream. |

Run `python exa-search-limits-bypass.py --help` for the full CLI list.

## Troubleshooting

- **OpenCode reports MCP connection errors:** verify the relay is running,
  `listen` matches the MCP URL, and the path ends in `/mcp`. Run
  `opencode mcp list`. Confirm `oauth: false` and `protocol: "legacy"` are in
  the active OpenCode config.
- **HTTP 403 Cloudflare block page:** the exit IP, ASN, or region is blocked
  by Exa's WAF. Rotating WARP IPs may not help on Cloudflare ASN 13335 or a
  blocked region. Use a FoxyProxy exit in an allowed region in
  `foxyproxy_only` mode.
- **HTTP 429 or free MCP rate-limit tool results:** Exa's keyless MCP tier
  limits `tools/call` per client IP and reports the limit as HTTP 429, a
  JSON-RPC error, or an HTTP 200 MCP tool result with `isError: true` and
  `_meta["ai.exa/rateLimited"]: true`. The relay cools the route down for
  `rate_limit_cooldown_seconds` and fails over within the same request. If
  every route is limited, reduce request rate, use multiple independent proxy
  exits, or configure an Exa API key.
- **FoxyProxy file rejected:** confirm the file exists, is valid FoxyProxy
  Standard JSON (`data`, `proxies`, or a root array), and contains active
  HTTP/SOCKS5 entries. Use `--verbose` or the TUI log to see the exact error.
- **Probe does not finish:** with unlimited defaults a blocked path retries
  forever by design. Press `S` in the TUI, Ctrl+C in the console, or set a
  finite `--warp-rotation-attempts` / `--attempts` value.
