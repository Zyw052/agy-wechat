# agy-wechat

A self-hosted bridge between the Tencent **iLink / openclaw-weixin** bot
protocol and a local `agy` agent CLI. It long-polls WeChat messages, runs
`agy -p` per chat with strict per-chat FIFO queues, and replies through the
official iLink API. A loopback HTTP endpoint lets `oc-bg` push background-job
completion notifications back into the active WeChat conversation.

## Architecture

```
 WeChat user
     │  (official iLink protocol)
     ▼
 ilinkai.weixin.qq.com ── long-poll getupdates ──► bridge.py
     ▲                                              │
     │  sendmessage / getuploadurl / CDN            │ per-chat FIFO worker
     └──────────────────────────────────────────────┤
                                                    ▼
                                             agy -p (subprocess)
                                                    │
 oc-bg ── POST /internal/job-done (127.0.0.1) ──────┘
```

- `bridge.py` — protocol client, queue workers, slash commands, loopback
  callback server. Existing `config.json` / `state.json` layouts are unchanged.
- `login.py` — shortcut for `python3 bridge.py login` (QR login).
- `tests/` — queue/callback regression tests plus mock-server protocol tests.

## Requirements

- Python 3.10+ (3.12 recommended)
- `aiohttp`, `cryptography`
- Optional: `qrcode` for terminal QR rendering (falls back to a URL)
- A local `agy` binary (`AGY_BIN`, config `agy_bin`, `PATH`, or
  `~/.local/bin/agy`)

## Quickstart

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install aiohttp cryptography qrcode
cp config.example.json config.json
cp .env.example .env                 # edit values
python3 bridge.py login              # scan the QR in WeChat
python3 bridge.py                    # start the bridge
```

`bridge.py login` calls the official
`POST /ilink/bot/get_bot_qrcode?bot_type=3`, renders the QR in the terminal,
then long-polls `GET /ilink/bot/get_qrcode_status`. It handles `wait`,
`scaned`, `confirmed`, `expired`, `need_verifycode`, `scaned_but_redirect`,
`verify_code_blocked`, and `binded_redirect`. On success it writes
`token`/`bot_token`, `account_id`/`ilink_bot_id`, `base_url`, and
`ilink_user_id` into `config.json` while preserving all other settings.

## Configuration

`config.json` is ignored by git. Start from `config.example.json`. Runtime
`state.json` (sync cursor, context tokens, pending queue) is also ignored.

Precedence for runtime knobs: explicit config → environment → portable
default. Important environment variables are documented in `.env.example`:

| Variable | Purpose |
| --- | --- |
| `AGY_WECHAT_CONFIG` / `AGY_WECHAT_STATE` | Config/state file paths |
| `AGY_BIN` / `AGY_CWD` | agy executable and working directory |
| `AGY_PROXY` | Optional egress proxy (empty = inherit environment) |
| `AGY_SK_ROUTE_TAG` | Optional official `SKRouteTag` route tag |
| `AGY_WECHAT_MEDIA_DIR` | Decrypted inbound media directory |
| `AGY_CALLBACK_PORT` | Loopback callback port (default `18799`) |

When `agy_bin` is unset the bridge uses `shutil.which("agy")`, then
`~/.local/bin/agy`; `agy_cwd` defaults to the current user's home. No personal
paths are compiled into the defaults.

## Protocol alignment

- Official headers: `iLink-App-Id`, `iLink-App-ClientVersion` encoded as
  `0x00MMNNPP` decimal (e.g. `3.0.1` → `196609`), optional `SKRouteTag`
  (+ `_cradle_hostname=g<tag>`), `AuthorizationType`, `X-WECHAT-UIN`, Bearer.
- `base_info.channel_version` is a standard `M.m.p` semver; `bot_agent` is
  declared for observability.
- `getUpdates` honors a server-returned `longpolling_timeout_ms`.
- `ret`/`errcode` `-14` pauses polling for **3600 s** (one hour), per the
  official spec.
- `msg/notifystart` and `msg/notifystop` are sent on lifecycle transitions and
  treated as non-fatal if the server does not support them.
- Media uses **AES-128-ECB + PKCS#7** with a hex `aeskey` and the official
  `getuploadurl` contract (`filekey`, `media_type`, `rawsize`, `rawfilemd5`,
  `filesize`, `no_need_thumb`, `aeskey` → `upload_full_url`/`upload_param` →
  `x-encrypted-param`). Image/file/voice/video items are supported on both
  inbound and outbound paths. Legacy base64/CBC inbound keys remain readable.

## oc-bg callback integration

The bridge exposes a loopback-only callback server:

```
GET  http://127.0.0.1:18799/healthz
POST http://127.0.0.1:18799/internal/job-done
```

Authenticate with `X-Callback-Token` (or `Authorization: Bearer <token>`).
The token is stored in `.callback_token` (mode `0600`, auto-generated). Set
`OC_BG_CALLBACK_URL` / `OC_BG_CALLBACK_TOKEN_FILE` in the `oc-bg` environment
to point at this endpoint; the callback wakes the agent to summarize the job
and falls back to a direct report if the agent is busy or fails.

## Tests

```bash
python3 -m pytest -q
# or: python3 -m unittest discover -s tests -v
```

The suite covers the original queue/callback behavior plus mock-server tests
for QR login (including PIN/refresh/redirect/bind states), AES-128-ECB media,
the `getuploadurl` contract and upload headers, the 1-hour `-14` backoff, and
config/env fallback.

## Security and terms of use

- `config.json`, `state.json`, `.env*`, and `.callback_token` are gitignored.
  Never commit bot tokens, WeChat user IDs, or callback tokens.
- The callback server binds `127.0.0.1` only. Keep it behind the local host.
- This project is an unofficial integration. You are responsible for complying
  with Tencent/WeChat terms, applicable laws, and rate limits. The bot token
  grants access to your account: treat it as a password and rotate it by
  re-running `bridge.py login` if leaked.
- Provided under the MIT License, without warranty.
