#!/usr/bin/env python3
"""Standalone iLink (openclaw-weixin / WeChat bot) <-> agy bridge.

Resilience features:
- Pending reply queue: unsent replies (ret=-2 / send failure) are persisted
  per-user in state.json and flushed on the user's next inbound message.
- Session expiry (ret=-14): clear ERROR log + 5-minute clean backoff.
- Protocol tracking: iLink-App-Id / iLink-App-ClientVersion headers, official
  semver channel_version, per-user last_token_ts and 24h outbound counter.
- Media: official AES-128-ECB+PKCS7 CDN upload/download for image/file/voice/
  video, with configurable media directory and text fallback on failure.
- Structured slash commands: /help /status /usage /model /effort /compact
  /new /list /switch (plus /状态 /新会话 aliases) with model/effort persisted
  in state.json and passed to agy -p.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
from logging.handlers import RotatingFileHandler
import random
import re
import secrets
import shutil
import signal
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

import aiohttp
from aiohttp import web
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = Path(
    os.environ.get("AGY_WECHAT_CONFIG") or str(BASE_DIR / "config.json")
)
STATE_PATH = Path(os.environ.get("AGY_WECHAT_STATE") or str(BASE_DIR / "state.json"))

# Resolved lazily per-client via config/env; this module default is portable.
MEDIA_DIR = Path(
    os.environ.get("AGY_WECHAT_MEDIA_DIR")
    or str(Path(tempfile.gettempdir()) / "agy-wechat-media")
)
SESSION_EXPIRED_RETS = {-14}
SEND_RETRYABLE_RETS = {-2}
OUTBOUND_WINDOW_SECONDS = 24 * 3600
# Official openclaw-weixin behavior: a -14 stale-token response pauses polls 1h.
SESSION_EXPIRED_BACKOFF = 3600.0

# Silent idle auto-compact defaults. All knobs can be overridden via config.json
# or the matching AGY_AUTO_COMPACT_* environment variables.
DEFAULT_AUTO_COMPACT = {
    "enabled": True,
    "turns": 25,
    "kb": 250,
    "idle_sec": 60,
    "cooldown_sec": 1800,
    "max_failures": 2,
}
AUTO_COMPACT_CHECK_INTERVAL = 15.0
AUTO_COMPACT_PENDING_KEY = "__pending__"
AUTO_COMPACT_PROMPT = "/compact"
# agy stores per-conversation transcripts here; the bridge only ever reads this
# file to measure growth and never mutates agy state.
DEFAULT_TRANSCRIPT_ROOT = (
    Path.home() / ".gemini" / "antigravity-cli" / "brain"
)
TRANSCRIPT_RELATIVE = Path(".system_generated") / "logs" / "transcript.jsonl"

CALLBACK_HOST = "127.0.0.1"
DEFAULT_CALLBACK_PORT = 18799
CALLBACK_TOKEN_PATH = BASE_DIR / ".callback_token"
CALLBACK_LOG_TAIL_LINES = 25

# Official iLink / openclaw-weixin protocol defaults.
APP_ID = "bot"
BOT_AGENT = "agy-wechat/3.0.1"
DEFAULT_CHANNEL_VERSION = "3.0.1"
DEFAULT_ILINK_BOT_TYPE = "3"
FIXED_LOGIN_BASE_URL = "https://ilinkai.weixin.qq.com"
DEFAULT_CDN_BASE_URL = "https://novac2c.cdn.weixin.qq.com/c2c"
DEFAULT_LONG_POLL_TIMEOUT_MS = 35000
QR_LONG_POLL_TIMEOUT_MS = 35000
MEDIA_MAX_BYTES = 100 * 1024 * 1024
UPLOAD_MAX_ATTEMPTS = 3
QR_MAX_REFRESH_COUNT = 3
VERSION_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)")

EFFORT_CHOICES = {"low", "medium", "high", "xhigh", "max"}
EFFORT_CN = {"low": "低", "medium": "中", "high": "高", "xhigh": "超高", "max": "最高"}
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)
MODEL_FAMILY_CN = {"neon": "霓虹", "carbon": "碳", "hydrogen": "氢"}

HELP_TEXT = (
    "命令大全：\n"
    "/help（命令大全）\n"
    "/status（查看运行状态与会话追踪）\n"
    "/usage（用量查询：模型/思考等级/会话体积/24h消息数）\n"
    "/model（查看可用模型列表及中文对照）\n"
    "/model <编号或模型名>（切换模型，传 default 恢复默认）\n"
    "/effort <low|medium|high|xhigh|max>（切换思考等级，不带参数查看当前）\n"
    "/compact（压缩当前会话上下文）\n"
    "/new（开启全新会话）\n"
    "/list（列出最近 10 个历史会话）\n"
    "/switch <编号或会话ID>（切回指定历史会话）\n"
    "/状态（= /status）\n"
    "/新会话（= /new）"
)

LOG = logging.getLogger("agy-wechat")

# Dedicated, low-volume audit trail for auto/manual compact events. This is
# intentionally separate from the main journald logger so operators can tail a
# small rotating file without scraping the full application log.
AUTO_COMPACT_LOG_DEFAULT = BASE_DIR / "logs" / "auto_compact.log"
AUTO_COMPACT_AUDIT_LOGGER = "agy_wechat.auto_compact"
AUTO_COMPACT_AUDIT_MAX_BYTES = 1_000_000
AUTO_COMPACT_AUDIT_BACKUPS = 3


def resolve_auto_compact_log_path(cfg: dict[str, Any]) -> Path:
    """Resolve the audit log path from env, config, or the default."""
    raw = os.environ.get("AUTO_COMPACT_LOG_FILE") or cfg.get(
        "auto_compact_log_file"
    )
    if raw is None or not str(raw).strip():
        return AUTO_COMPACT_LOG_DEFAULT
    return Path(str(raw)).expanduser()


def build_auto_compact_audit_logger(path: Path | str | None = None) -> logging.Logger:
    """Return the dedicated audit logger writing to a rotating file.

    Safe to call repeatedly: a single RotatingFileHandler is kept per target
    path and swapped if the configured path changes.
    """
    logger = logging.getLogger(AUTO_COMPACT_AUDIT_LOGGER)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    target = Path(path or AUTO_COMPACT_LOG_DEFAULT).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    existing: RotatingFileHandler | None = None
    for handler in list(logger.handlers):
        if not isinstance(handler, RotatingFileHandler):
            logger.removeHandler(handler)
            continue
        if Path(handler.baseFilename).resolve() == target:
            existing = handler
        else:
            logger.removeHandler(handler)
            handler.close()
    if existing is None:
        existing = RotatingFileHandler(
            str(target),
            maxBytes=AUTO_COMPACT_AUDIT_MAX_BYTES,
            backupCount=AUTO_COMPACT_AUDIT_BACKUPS,
            encoding="utf-8",
        )
        existing.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(message)s")
        )
        logger.addHandler(existing)
    return logger


def load_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    try:
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else default
    except FileNotFoundError:
        return default
    except Exception as exc:  # noqa: BLE001
        LOG.error("failed reading %s: %s", path.name, exc)
        return default


def save_json_atomic(path: Path, data: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _coerce_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on", "enable", "enabled"):
        return True
    if text in ("0", "false", "no", "off", "disable", "disabled"):
        return False
    return default


def _coerce_number(value: Any, default: float, *, minimum: float = 0.0) -> float:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return num if num >= minimum else default


def resolve_auto_compact_config(cfg: dict[str, Any]) -> dict[str, Any]:
    """Resolve auto-compact knobs from config.json overlaid by env vars."""
    d = DEFAULT_AUTO_COMPACT

    def pick(key: str, env: str) -> Any:
        raw = os.environ.get(env)
        if raw is None or not str(raw).strip():
            raw = cfg.get(key)
        return raw

    return {
        "enabled": _coerce_bool(
            pick("auto_compact_enabled", "AGY_AUTO_COMPACT_ENABLED"), d["enabled"]
        ),
        "turns": int(
            _coerce_number(
                pick("auto_compact_turns", "AGY_AUTO_COMPACT_TURNS"),
                d["turns"],
                minimum=1,
            )
        ),
        "kb": int(
            _coerce_number(
                pick("auto_compact_kb", "AGY_AUTO_COMPACT_KB"), d["kb"], minimum=1
            )
        ),
        "idle_sec": _coerce_number(
            pick("auto_compact_idle_sec", "AGY_AUTO_COMPACT_IDLE_SEC"),
            d["idle_sec"],
            minimum=0,
        ),
        "cooldown_sec": _coerce_number(
            pick("auto_compact_cooldown_sec", "AGY_AUTO_COMPACT_COOLDOWN_SEC"),
            d["cooldown_sec"],
            minimum=0,
        ),
        "max_failures": int(
            _coerce_number(
                pick("auto_compact_max_failures", "AGY_AUTO_COMPACT_MAX_FAILURES"),
                d["max_failures"],
                minimum=1,
            )
        ),
    }


# ---------------------------------------------------------------------------
# Protocol helpers (version, route tag, config/env resolution)
# ---------------------------------------------------------------------------

def normalize_channel_version(value: str | None) -> str:
    """Return the official M.m.p prefix of a version string."""
    match = VERSION_RE.match(str(value or "").strip())
    if not match:
        return DEFAULT_CHANNEL_VERSION
    major, minor, patch = (min(int(part), 255) for part in match.groups())
    return f"{major}.{minor}.{patch}"


def encode_client_version(version: str | None) -> int:
    """Encode M.m.p as the official 0x00MMNNPP uint32."""
    match = VERSION_RE.match(str(version or "").strip())
    if not match:
        return 0
    major, minor, patch = (int(part) & 0xFF for part in match.groups())
    return (major << 16) | (minor << 8) | patch


def encode_client_version_header(version: str | None) -> str:
    """iLink-App-ClientVersion is the decimal string of 0x00MMNNPP."""
    return str(encode_client_version(version))


def resolve_route_tag(cfg: dict[str, Any]) -> str:
    return str(
        cfg.get("sk_route_tag")
        or cfg.get("route_tag")
        or os.environ.get("AGY_SK_ROUTE_TAG")
        or ""
    ).strip()


def route_tag_value(tag: str) -> str:
    tag = str(tag or "").strip()
    if not tag:
        return ""
    return tag if tag.startswith("g") else f"g{tag}"


def append_route_tag(url: str, tag: str) -> str:
    """Append the official `_cradle_hostname=g<tag>` query parameter."""
    value = route_tag_value(tag)
    if not value:
        return url
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query["_cradle_hostname"] = value
    return urlunparse(parsed._replace(query=urlencode(query)))


def resolve_agy_bin(cfg: dict[str, Any]) -> str:
    """Resolve agy dynamically: config > env > PATH > ~/.local/bin/agy."""
    configured = str(cfg.get("agy_bin") or "").strip()
    if configured:
        return configured
    env_value = str(os.environ.get("AGY_BIN") or "").strip()
    if env_value:
        return env_value
    found = shutil.which("agy")
    if found:
        return found
    return str(Path.home() / ".local" / "bin" / "agy")


def resolve_agy_cwd(cfg: dict[str, Any]) -> str:
    configured = str(cfg.get("agy_cwd") or "").strip()
    if configured:
        return configured
    env_value = str(os.environ.get("AGY_CWD") or "").strip()
    if env_value:
        return env_value
    return str(Path.home())


def resolve_media_dir(cfg: dict[str, Any]) -> Path:
    configured = str(cfg.get("media_dir") or "").strip()
    if configured:
        return Path(configured)
    env_value = str(os.environ.get("AGY_WECHAT_MEDIA_DIR") or "").strip()
    if env_value:
        return Path(env_value)
    return MEDIA_DIR


def resolve_proxy(cfg: dict[str, Any]) -> str:
    configured = str(cfg.get("proxy") or "").strip()
    if configured:
        return configured
    return str(os.environ.get("AGY_PROXY") or "").strip()


def normalize_base_url(value: str | None, fallback: str = FIXED_LOGIN_BASE_URL) -> str:
    base = str(value or "").strip().rstrip("/")
    if not base:
        return fallback.rstrip("/")
    if not re.match(r"^https?://", base, re.IGNORECASE):
        base = "https://" + base
    return base.rstrip("/")


# ---------------------------------------------------------------------------
# AES helpers (official CDN media: AES-128-ECB + PKCS7; CBC kept for legacy)
# ---------------------------------------------------------------------------

def aes_ecb_padded_size(plaintext_size: int) -> int:
    """Official aesEcbPaddedSize: ceil((n + 1) / 16) * 16."""
    if plaintext_size < 0:
        raise ValueError("plaintext_size must be non-negative")
    return ((plaintext_size // 16) + 1) * 16


def aes_ecb_encrypt(data: bytes, key: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    plain = decryptor.update(data) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(plain) + unpadder.finalize()


def decode_media_key(value: str) -> bytes:
    """Decode official hex keys and legacy base64 keys (16 raw or 32 hex)."""
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("empty media key")
    if re.fullmatch(r"[0-9a-fA-F]{32}", raw):
        return bytes.fromhex(raw)
    try:
        decoded = base64.b64decode(raw, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"invalid media key encoding: {exc}") from exc
    if len(decoded) == 16:
        return decoded
    if len(decoded) == 32 and re.fullmatch(rb"[0-9a-fA-F]{32}", decoded):
        return bytes.fromhex(decoded.decode("ascii"))
    raise ValueError(f"media key must decode to 16 bytes or 32 hex chars, got {len(decoded)}")


def aes_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = decryptor.update(data) + decryptor.finalize()
    try:
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(plain) + unpadder.finalize()
    except ValueError:
        return plain  # tolerate non-PKCS7 payloads


def aes_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


class State:
    def __init__(self, cfg: dict[str, Any]) -> None:
        raw = load_json(STATE_PATH, {})
        self.sync_buf = str(raw.get("sync_buf", cfg.get("initial_sync_buf", "")))
        ctx = raw.get("context_tokens")
        if not isinstance(ctx, dict):
            ctx = cfg.get("initial_context_tokens", {})
        self.context_tokens: dict[str, str] = {
            str(k): str(v) for k, v in ctx.items() if str(v).strip()
        }
        self.conversation_id: str | None = raw.get("conversation_id") or None
        pending = raw.get("pending_replies")
        self.pending_replies: dict[str, list[str]] = {
            str(k): [str(x) for x in v] if isinstance(v, list) else []
            for k, v in (pending.items() if isinstance(pending, dict) else [])
        }
        last_ts = raw.get("last_token_ts")
        self.last_token_ts: dict[str, float] = {
            str(k): float(v) for k, v in (last_ts.items() if isinstance(last_ts, dict) else [])
        }
        outbound = raw.get("outbound_24h")
        self.outbound_24h: dict[str, list[float]] = {
            str(k): [float(x) for x in v] if isinstance(v, list) else []
            for k, v in (outbound.items() if isinstance(outbound, dict) else [])
        }
        self.model = str(raw.get("model") or "").strip()
        self.effort = str(raw.get("effort") or "").strip()
        self.last_active_chat = str(raw.get("last_active_chat") or "").strip()
        try:
            self.last_active_ts = float(raw.get("last_active_ts") or 0)
        except (TypeError, ValueError):
            self.last_active_ts = 0.0
        recent = raw.get("recent_conversations")
        self.recent_conversations: list[dict[str, str]] = (
            [
                {"id": str(e.get("id", "")), "title": str(e.get("title", ""))}
                for e in recent
                if isinstance(e, dict) and str(e.get("id", "")).strip()
            ]
            if isinstance(recent, list)
            else []
        )
        self.auto_compact: dict[str, dict[str, Any]] = {}
        raw_ac = raw.get("auto_compact")
        if isinstance(raw_ac, dict):
            for key, value in raw_ac.items():
                if not isinstance(value, dict):
                    continue
                self.auto_compact[str(key)] = self._sanitize_compact_record(value)
        self.started_at = time.time()

    @staticmethod
    def _sanitize_compact_record(value: dict[str, Any]) -> dict[str, Any]:
        def _int(name: str) -> int:
            try:
                return max(0, int(value.get(name) or 0))
            except (TypeError, ValueError):
                return 0

        def _float(name: str) -> float:
            try:
                return max(0.0, float(value.get(name) or 0))
            except (TypeError, ValueError):
                return 0.0

        return {
            "turns_since_compact": _int("turns_since_compact"),
            "last_compact_transcript_bytes": _int(
                "last_compact_transcript_bytes"
            ),
            "last_compact_ts": _float("last_compact_ts"),
            "last_activity_ts": _float("last_activity_ts"),
            "consecutive_compact_failures": _int(
                "consecutive_compact_failures"
            ),
            "auto_compact_paused": bool(value.get("auto_compact_paused")),
        }

    def save(self) -> None:
        save_json_atomic(
            STATE_PATH,
            {
                "sync_buf": self.sync_buf,
                "context_tokens": self.context_tokens,
                "conversation_id": self.conversation_id,
                "pending_replies": self.pending_replies,
                "last_token_ts": self.last_token_ts,
                "outbound_24h": self.outbound_24h,
                "model": self.model,
                "effort": self.effort,
                "last_active_chat": self.last_active_chat,
                "last_active_ts": self.last_active_ts,
                "recent_conversations": self.recent_conversations,
                "auto_compact": self.auto_compact,
                "updated_at": int(time.time()),
            },
        )

    def queue_pending(self, user_id: str, chunks: list[str]) -> None:
        if not chunks:
            return
        self.pending_replies.setdefault(user_id, []).extend(chunks)
        self.save()
        LOG.info("queued %d pending reply chunk(s) for %s", len(chunks), user_id)

    def take_pending(self, user_id: str) -> list[str]:
        chunks = self.pending_replies.pop(user_id, [])
        if chunks:
            self.save()
        return chunks

    def record_outbound(self, user_id: str) -> None:
        now = time.time()
        stamps = [t for t in self.outbound_24h.get(user_id, []) if now - t < OUTBOUND_WINDOW_SECONDS]
        stamps.append(now)
        self.outbound_24h[user_id] = stamps
        self.save()

    def outbound_count_24h(self, user_id: str) -> int:
        now = time.time()
        return sum(1 for t in self.outbound_24h.get(user_id, []) if now - t < OUTBOUND_WINDOW_SECONDS)

    def prune_outbound(self) -> None:
        now = time.time()
        for user_id in list(self.outbound_24h):
            stamps = [t for t in self.outbound_24h[user_id] if now - t < OUTBOUND_WINDOW_SECONDS]
            if stamps:
                self.outbound_24h[user_id] = stamps
            else:
                self.outbound_24h.pop(user_id, None)


class ILinkClient:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.base_url = normalize_base_url(cfg["base_url"])
        self.cdn_base_url = normalize_base_url(
            cfg.get("cdn_base_url") or DEFAULT_CDN_BASE_URL, DEFAULT_CDN_BASE_URL
        )
        self.token = str(cfg["token"])
        self.api_timeout = max(10.0, int(cfg.get("api_timeout_ms", 120000)) / 1000)
        self.long_poll_timeout = max(
            5.0, int(cfg.get("long_poll_timeout_ms", DEFAULT_LONG_POLL_TIMEOUT_MS)) / 1000
        )
        self.channel_version = normalize_channel_version(
            str(cfg.get("channel_version") or DEFAULT_CHANNEL_VERSION)
        )
        self.client_version_header = encode_client_version_header(self.channel_version)
        self.app_id = str(cfg.get("ilink_app_id") or APP_ID)
        self.bot_agent = str(cfg.get("bot_agent") or BOT_AGENT)
        self.route_tag = resolve_route_tag(cfg)
        self.media_dir = resolve_media_dir(cfg)
        self._session: aiohttp.ClientSession | None = None
        self._typing_tickets: dict[str, tuple[str, float]] = {}

    async def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=self.api_timeout)
            )
        return self._session

    async def close(self) -> None:
        if self._session is not None and not self._session.closed:
            await self._session.close()
        self._session = None

    def app_headers(self) -> dict[str, str]:
        headers = {
            "iLink-App-Id": self.app_id,
            "iLink-App-ClientVersion": self.client_version_header,
        }
        if self.route_tag:
            headers["SKRouteTag"] = self.route_tag
        return headers

    def headers(self) -> dict[str, str]:
        """Headers for authenticated JSON POST requests."""
        headers = {
            "Content-Type": "application/json",
            "AuthorizationType": "ilink_bot_token",
            "Authorization": f"Bearer {self.token}",
            "X-WECHAT-UIN": base64.b64encode(
                str(random.getrandbits(32)).encode("utf-8")
            ).decode("utf-8"),
        }
        headers.update(self.app_headers())
        return headers

    def cdn_headers(self) -> dict[str, str]:
        return {"Content-Type": "application/octet-stream"}

    def base_info(self) -> dict[str, str]:
        return {
            "channel_version": self.channel_version,
            "bot_agent": self.bot_agent,
        }

    def set_long_poll_timeout_ms(self, value: Any) -> bool:
        """Honor server-returned longpolling_timeout_ms when sane."""
        try:
            ms = int(value)
        except (TypeError, ValueError):
            return False
        if ms <= 0:
            return False
        self.long_poll_timeout = max(1.0, ms / 1000)
        return True

    async def request(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        sess = await self.session()
        url = append_route_tag(f"{self.base_url}/{endpoint.lstrip('/')}", self.route_tag)
        req_timeout = timeout if timeout is not None else self.api_timeout
        body = dict(payload)
        body.setdefault("base_info", self.base_info())
        async with sess.post(
            url,
            json=body,
            headers=self.headers(),
            timeout=aiohttp.ClientTimeout(total=req_timeout),
        ) as resp:
            text = await resp.text()
            if resp.status >= 400:
                raise RuntimeError(f"{endpoint} HTTP {resp.status}: {text[:200]}")
            if not text:
                return {}
            data = json.loads(text)
            if not isinstance(data, dict):
                raise RuntimeError(f"{endpoint} unexpected payload")
            return data

    async def get_updates(self, sync_buf: str) -> dict[str, Any]:
        return await self.request(
            "ilink/bot/getupdates",
            {"get_updates_buf": sync_buf},
            timeout=self.long_poll_timeout + 15,
        )

    async def notify(self, endpoint: str) -> dict[str, Any]:
        return await self.request(endpoint, {}, timeout=10)

    async def notify_start(self) -> dict[str, Any]:
        return await self.notify("ilink/bot/msg/notifystart")

    async def notify_stop(self) -> dict[str, Any]:
        return await self.notify("ilink/bot/msg/notifystop")

    async def send_text(self, user_id: str, text: str, context_token: str) -> bool:
        if not text:
            return False
        if not context_token:
            LOG.warning("no context_token for %s; cannot send", user_id)
            return False
        data = await self.request(
            "ilink/bot/sendmessage",
            {
                "msg": {
                    "from_user_id": "",
                    "to_user_id": user_id,
                    "client_id": uuid.uuid4().hex,
                    "message_type": 2,
                    "message_state": 2,
                    "context_token": context_token,
                    "item_list": [{"type": 1, "text_item": {"text": text}}],
                },
            },
        )
        ret = int(data.get("ret") or 0)
        if ret != 0 or int(data.get("errcode") or 0) != 0:
            LOG.warning(
                "sendmessage failed user=%s ret=%s errcode=%s errmsg=%s",
                user_id,
                data.get("ret"),
                data.get("errcode"),
                str(data.get("errmsg", ""))[:120],
            )
            self._last_send_ret = ret
            return False
        self._last_send_ret = 0
        return True

    _last_send_ret: int = 0

    # -- inbound media ------------------------------------------------------

    def _media_download_url(self, media: dict[str, Any]) -> str:
        ref = media.get("media") if isinstance(media.get("media"), dict) else media
        for key in ("full_url", "cdn_url", "url", "download_url", "file_url"):
            url = str(ref.get(key, "") or media.get(key, "")).strip()
            if url:
                return url
        param = str(ref.get("encrypt_query_param") or media.get("encrypt_query_param") or "").strip()
        if param and self.cdn_base_url:
            return f"{self.cdn_base_url}/download?encrypted_query_param={quote(param)}"
        if self.cdn_base_url:
            file_id = str(media.get("file_id") or media.get("cdn_file_id") or "").strip()
            if file_id:
                return f"{self.cdn_base_url}/{file_id.lstrip('/')}"
        return ""

    async def download_media(self, media: dict[str, Any], *, dest_name: str) -> Path | None:
        url = self._media_download_url(media)
        if not url:
            LOG.warning("media item has no CDN url")
            return None
        try:
            sess = await self.session()
            async with sess.get(
                url, headers=self.cdn_headers(), timeout=aiohttp.ClientTimeout(total=120)
            ) as resp:
                if resp.status >= 400:
                    LOG.warning("CDN download HTTP %s for %s", resp.status, url[:120])
                    return None
                blob = await resp.read()
        except Exception as exc:  # noqa: BLE001
            LOG.warning("CDN download failed: %s", exc)
            return None
        if len(blob) > MEDIA_MAX_BYTES:
            LOG.warning("media too large (%d bytes); skipping", len(blob))
            return None
        ref = media.get("media") if isinstance(media.get("media"), dict) else media
        key_value = str(
            media.get("aeskey")
            or ref.get("aes_key")
            or media.get("aes_key")
            or ""
        ).strip()
        if key_value:
            try:
                key = decode_media_key(key_value)
                legacy_iv = str(media.get("iv") or ref.get("iv") or "").strip()
                if legacy_iv:
                    blob = aes_cbc_decrypt(blob, key, decode_media_key(legacy_iv))
                else:
                    blob = aes_ecb_decrypt(blob, key)
            except Exception as exc:  # noqa: BLE001
                LOG.warning("CDN AES decrypt failed (%s); saving raw payload", exc)
        media_dir = self.media_dir
        media_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", dest_name)[:80] or f"media_{int(time.time())}"
        dest = media_dir / f"{int(time.time())}_{uuid.uuid4().hex[:6]}_{safe_name}"
        dest.write_bytes(blob)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        LOG.info("media saved: %s (%d bytes)", dest, len(blob))
        return dest

    # -- outbound media -----------------------------------------------------

    @staticmethod
    def media_type_for_path(path: Path) -> int:
        """Official UploadMediaType: 1 image, 2 video, 3 file, 4 voice."""
        suffix = path.suffix.lower()
        if suffix in {".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".heic"}:
            return 1
        if suffix in {".mp4", ".mov", ".m4v", ".avi", ".mkv", ".webm"}:
            return 2
        if suffix in {".silk", ".amr", ".mp3", ".wav", ".ogg", ".m4a", ".aac"}:
            return 4
        return 3

    async def _upload_to_cdn(
        self,
        ciphertext: bytes,
        *,
        upload_full_url: str,
        upload_param: str,
        filekey: str,
    ) -> str:
        url = upload_full_url.strip()
        if not url and upload_param:
            url = (
                f"{self.cdn_base_url}/upload?encrypted_query_param="
                f"{quote(upload_param)}&filekey={quote(filekey)}"
            )
        if not url:
            raise RuntimeError("getuploadurl returned no upload_full_url/upload_param")
        last_error: Exception | None = None
        for attempt in range(1, UPLOAD_MAX_ATTEMPTS + 1):
            try:
                sess = await self.session()
                async with sess.post(
                    url,
                    data=ciphertext,
                    headers=self.cdn_headers(),
                    timeout=aiohttp.ClientTimeout(total=120),
                ) as resp:
                    if 400 <= resp.status < 500:
                        body = await resp.text()
                        raise RuntimeError(
                            f"CDN upload client error {resp.status}: {body[:200]}"
                        )
                    if resp.status != 200:
                        raise RuntimeError(f"CDN upload server error {resp.status}")
                    param = resp.headers.get("x-encrypted-param", "").strip()
                    if param:
                        return param
                    raise RuntimeError("CDN upload missing x-encrypted-param")
            except Exception as exc:  # noqa: BLE001
                last_error = exc
                if "client error" in str(exc):
                    raise
                LOG.warning(
                    "CDN upload attempt %d/%d failed: %s",
                    attempt,
                    UPLOAD_MAX_ATTEMPTS,
                    exc,
                )
        raise last_error or RuntimeError("CDN upload failed")

    async def send_media(
        self,
        user_id: str,
        media_path: str | Path,
        context_token: str,
        *,
        media_type: int | None = None,
    ) -> bool:
        if not context_token:
            LOG.warning("no context_token for %s; cannot send media", user_id)
            return False
        try:
            path = Path(media_path)
            raw = path.read_bytes()
            rawsize = len(raw)
            rawfilemd5 = hashlib.md5(raw).hexdigest()
            filesize = aes_ecb_padded_size(rawsize)
            filekey = uuid.uuid4().hex
            aeskey = os.urandom(16)
            aeskey_hex = aeskey.hex()
            ciphertext = aes_ecb_encrypt(raw, aeskey)
            resolved_type = int(media_type or self.media_type_for_path(path))
            data = await self.request(
                "ilink/bot/getuploadurl",
                {
                    "filekey": filekey,
                    "media_type": resolved_type,
                    "to_user_id": user_id,
                    "rawsize": rawsize,
                    "rawfilemd5": rawfilemd5,
                    "filesize": filesize,
                    "no_need_thumb": True,
                    "aeskey": aeskey_hex,
                },
            )
            ret = int(data.get("ret") or 0)
            if ret != 0:
                LOG.warning(
                    "getuploadurl failed ret=%s errmsg=%s",
                    ret,
                    str(data.get("errmsg", ""))[:120],
                )
                return False
            download_param = await self._upload_to_cdn(
                ciphertext,
                upload_full_url=str(data.get("upload_full_url") or ""),
                upload_param=str(data.get("upload_param") or ""),
                filekey=filekey,
            )
            media_ref = {
                "encrypt_query_param": download_param,
                "aes_key": base64.b64encode(aeskey_hex.encode("utf-8")).decode("utf-8"),
                "encrypt_type": 1,
            }
            if self.cdn_base_url:
                media_ref["full_url"] = (
                    f"{self.cdn_base_url}/download?encrypted_query_param={quote(download_param)}"
                )
            item: dict[str, Any]
            if resolved_type == 1:
                item = {
                    "type": 2,
                    "image_item": {"media": media_ref, "mid_size": filesize},
                }
            elif resolved_type == 2:
                item = {
                    "type": 5,
                    "video_item": {"media": media_ref, "video_size": filesize},
                }
            elif resolved_type == 4:
                item = {"type": 3, "voice_item": {"media": media_ref}}
            else:
                item = {
                    "type": 4,
                    "file_item": {
                        "media": media_ref,
                        "file_name": path.name,
                        "len": str(rawsize),
                    },
                }
            send_data = await self.request(
                "ilink/bot/sendmessage",
                {
                    "msg": {
                        "from_user_id": "",
                        "to_user_id": user_id,
                        "client_id": uuid.uuid4().hex,
                        "message_type": 2,
                        "message_state": 2,
                        "context_token": context_token,
                        "item_list": [item],
                    },
                },
            )
            if int(send_data.get("ret") or 0) != 0 or int(send_data.get("errcode") or 0) != 0:
                LOG.warning(
                    "sendmedia failed ret=%s errmsg=%s",
                    send_data.get("ret"),
                    str(send_data.get("errmsg", ""))[:120],
                )
                return False
            LOG.info(
                "media sent to %s from %s (type=%d, %d bytes)",
                user_id,
                path.name,
                resolved_type,
                rawsize,
            )
            return True
        except Exception as exc:  # noqa: BLE001
            LOG.warning("send_media failed (%s); fallback to text", exc)
            return False

    async def send_image(self, user_id: str, image_path: str | Path, context_token: str) -> bool:
        return await self.send_media(user_id, image_path, context_token, media_type=1)

    async def get_typing_ticket(self, user_id: str, context_token: str) -> str:
        cached = self._typing_tickets.get(user_id)
        if cached and cached[1] > time.monotonic() and cached[0]:
            return cached[0]
        data = await self.request(
            "ilink/bot/getconfig",
            {"ilink_user_id": user_id, "context_token": context_token},
        )
        if int(data.get("ret") or 0) != 0 or int(data.get("errcode") or 0) != 0:
            raise RuntimeError("getconfig rejected")
        ticket = str(data.get("typing_ticket", "")).strip()
        if ticket:
            self._typing_tickets[user_id] = (ticket, time.monotonic() + 55)
        return ticket

    async def send_typing(
        self, user_id: str, context_token: str, *, cancel: bool
    ) -> None:
        ticket = await self.get_typing_ticket(user_id, context_token)
        if not ticket:
            return
        await self.request(
            "ilink/bot/sendtyping",
            {
                "ilink_user_id": user_id,
                "typing_ticket": ticket,
                "status": 2 if cancel else 1,
            },
        )



class TypingSession:
    def __init__(self, client: ILinkClient, user_id: str, context_token: str) -> None:
        self.client = client
        self.user_id = user_id
        self.context_token = context_token
        self._task: asyncio.Task[None] | None = None
        self._stop = False

    async def _loop(self) -> None:
        while not self._stop:
            try:
                await self.client.send_typing(
                    self.user_id, self.context_token, cancel=False
                )
            except Exception as exc:  # noqa: BLE001
                LOG.debug("typing start failed: %s", exc)
                return
            for _ in range(10):
                if self._stop:
                    return
                await asyncio.sleep(0.5)

    async def __aenter__(self) -> "TypingSession":
        self._task = asyncio.create_task(self._loop())
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        self._stop = True
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        try:
            await self.client.send_typing(self.user_id, self.context_token, cancel=True)
        except Exception as exc:  # noqa: BLE001
            LOG.debug("typing cancel failed: %s", exc)


def split_text(text: str, limit: int = 1500) -> list[str]:
    text = text.strip()
    if not text:
        return []
    chunks: list[str] = []
    while len(text) > limit:
        cut = text.rfind("\n", 0, limit)
        if cut < limit // 2:
            cut = limit
        chunks.append(text[:cut])
        text = text[cut:].lstrip("\n")
    if text:
        chunks.append(text)
    return chunks


def agy_env(cfg: dict[str, Any], agy_bin: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    proxy = resolve_proxy(cfg)
    if proxy:
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            env[key] = proxy
        for key in ("http_proxy", "https_proxy", "all_proxy"):
            env[key] = proxy
    no_proxy = str(cfg.get("no_proxy", "") or "")
    if no_proxy:
        env["NO_PROXY"] = no_proxy
        env["no_proxy"] = no_proxy
    # Preserve the caller's HOME (service environments often set it), else
    # fall back to the current user's home directory. Never hardcode a user.
    env["HOME"] = env.get("HOME") or str(Path.home())
    bin_path = agy_bin or cfg.get("agy_bin") or ""
    if bin_path:
        bindir = str(Path(str(bin_path)).parent)
        current = env.get("PATH", os.defpath)
        env["PATH"] = bindir + os.pathsep + current
    return env


def parse_agy_output(stdout: str) -> dict[str, Any] | None:
    for line in reversed(stdout.strip().splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    return None


class Bridge:
    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.state = State(cfg)
        # Migration/robustness: if we already know a live chat, use it as the
        # fallback target immediately after a restart (before the next message).
        if not self.state.last_active_chat and self.state.context_tokens:
            self.state.last_active_chat = max(
                self.state.context_tokens,
                key=lambda u: self.state.last_token_ts.get(u, 0.0),
            )
            self.state.last_active_ts = self.state.last_token_ts.get(
                self.state.last_active_chat, time.time()
            )
            self.state.save()
        self.client = ILinkClient(cfg)
        self.whitelist = {str(x) for x in cfg.get("whitelist", [])}
        self.agy_bin = resolve_agy_bin(cfg)
        self.agy_cwd = resolve_agy_cwd(cfg)
        # Widened single-turn budget: long OpenCode jobs are expected now.
        self.agy_timeout = max(300.0, float(cfg.get("agy_timeout_seconds", 3600) or 3600))
        self.callback_wake_timeout = max(
            30.0, float(os.environ.get("AGY_CALLBACK_WAKE_TIMEOUT", "150") or 150)
        )
        self.callback_lock_wait = max(
            1.0, float(os.environ.get("AGY_CALLBACK_LOCK_WAIT", "15") or 15)
        )
        self.callback_port = int(
            os.environ.get("AGY_CALLBACK_PORT")
            or cfg.get("callback_port")
            or DEFAULT_CALLBACK_PORT
        )
        self.callback_token_path = Path(
            os.environ.get("AGY_CALLBACK_TOKEN_FILE") or str(CALLBACK_TOKEN_PATH)
        )
        self._callback_token = self._load_or_create_callback_token()
        self._callback_runner: web.AppRunner | None = None
        self._callback_port_actual = 0
        # Per-chat serial queues: one worker per chat, strict FIFO.
        self._queues: dict[str, asyncio.Queue[dict[str, Any]]] = {}
        self._workers: dict[str, asyncio.Task[None]] = {}
        # Global agy process lock: never run two `agy -p` at the same time.
        self._agy_lock = asyncio.Lock()
        self._lock = asyncio.Lock()
        self._stop = asyncio.Event()
        # Silent idle auto-compact: resolved config + optional transcript path.
        self.acfg = resolve_auto_compact_config(cfg)
        self._transcript_override = str(
            os.environ.get("AGY_AUTO_COMPACT_TRANSCRIPT")
            or cfg.get("auto_compact_transcript")
            or ""
        ).strip()
        self._auto_compact_task: asyncio.Task[None] | None = None
        self.audit_log = build_auto_compact_audit_logger(
            resolve_auto_compact_log_path(cfg)
        )

    # -- per-chat serial queue ---------------------------------------------

    @staticmethod
    def _queue_key_for_message(msg: dict[str, Any]) -> str:
        user_id = str(msg.get("from_user_id", "")).strip()
        return user_id or "__unknown__"

    def _ensure_worker(self, key: str) -> asyncio.Queue[dict[str, Any]]:
        queue = self._queues.get(key)
        if queue is None:
            queue = asyncio.Queue()
            self._queues[key] = queue
            self._workers[key] = asyncio.create_task(self._worker(key, queue))
        return queue

    async def _worker(self, key: str, queue: asyncio.Queue[dict[str, Any]]) -> None:
        while not self._stop.is_set():
            job = await queue.get()
            try:
                if job.get("kind") == "callback":
                    await self._handle_callback_job(job["payload"])
                else:
                    await self.handle(job["msg"])
            except asyncio.CancelledError:
                queue.task_done()
                raise
            except Exception as exc:  # noqa: BLE001
                LOG.exception("queued job failed chat=%s: %s", key, exc)
            finally:
                queue.task_done()

    async def enqueue_message(self, msg: dict[str, Any]) -> None:
        key = self._queue_key_for_message(msg)
        self._ensure_worker(key).put_nowait({"kind": "message", "msg": msg})

    async def enqueue_callback(self, payload: dict[str, Any]) -> str:
        key = (
            str(payload.get("chat_id") or "").strip()
            or self.state.last_active_chat
            or "__callback__"
        )
        self._ensure_worker(key).put_nowait({"kind": "callback", "payload": payload})
        LOG.info(
            "callback job enqueued job_id=%s chat=%s workers=%d",
            payload.get("job_id"),
            key,
            len(self._workers),
        )
        return key

    def build_agy_args(self, prompt: str, conversation_id: str | None) -> list[str]:
        args = [self.agy_bin, "-p", prompt, "--output-format", "json"]
        if self.state.model:
            args += ["--model", self.state.model]
        if self.state.effort:
            args += ["--effort", self.state.effort]
        if conversation_id:
            args += ["--conversation", conversation_id]
        return args

    async def run_agy(
        self,
        prompt: str,
        conversation_id: str | None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        args = self.build_agy_args(prompt, conversation_id)
        turn_timeout = self.agy_timeout if timeout is None else timeout
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=self.agy_cwd,
            env=agy_env(self.cfg, self.agy_bin),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(), timeout=turn_timeout
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return {"status": "TIMEOUT", "response": "agy 执行超时，请稍后再试。"}
        stdout = stdout_b.decode("utf-8", "replace")
        stderr = stderr_b.decode("utf-8", "replace")
        parsed = parse_agy_output(stdout)
        if proc.returncode != 0:
            LOG.warning("agy exited %s: %s", proc.returncode, stderr[-300:])
            if parsed and parsed.get("response"):
                return parsed
            return {"status": "ERROR", "response": f"agy 执行失败（exit {proc.returncode}）。"}
        if not parsed:
            LOG.warning("agy output unparsable: %s", stdout[-300:])
            return {"status": "ERROR", "response": "agy 返回内容无法解析。"}
        return parsed

    async def reply(self, user_id: str, text: str) -> None:
        token = self.state.context_tokens.get(user_id, "")
        chunks = split_text(text)
        remaining: list[str] = list(chunks)
        while remaining:
            chunk = remaining[0]
            if not await self.client.send_text(user_id, chunk, token):
                self.state.queue_pending(user_id, remaining)
                if self.client._last_send_ret in SEND_RETRYABLE_RETS:
                    LOG.info("ret=%s for %s; reply persisted as pending", self.client._last_send_ret, user_id)
                return
            remaining.pop(0)
            self.state.record_outbound(user_id)
            await asyncio.sleep(0.2)

    async def send_or_queue_image(self, user_id: str, image_path: str, caption: str) -> bool:
        return await self.send_or_queue_media(user_id, image_path, caption, media_type=1)

    async def send_or_queue_media(
        self,
        user_id: str,
        media_path: str,
        caption: str,
        *,
        media_type: int | None = None,
    ) -> bool:
        token = self.state.context_tokens.get(user_id, "")
        if await self.client.send_media(
            user_id, media_path, token, media_type=media_type
        ):
            self.state.record_outbound(user_id)
            if caption.strip():
                await self.reply(user_id, caption)
            return True
        await self.reply(user_id, caption.strip() or f"[媒体发送失败: {media_path}]")
        return False

    async def flush_pending(self, user_id: str) -> None:
        chunks = self.state.take_pending(user_id)
        if not chunks:
            return
        token = self.state.context_tokens.get(user_id, "")
        LOG.info("flushing %d pending chunk(s) for %s", len(chunks), user_id)
        remaining = list(chunks)
        while remaining:
            chunk = remaining[0]
            if not await self.client.send_text(user_id, chunk, token):
                self.state.queue_pending(user_id, remaining)
                return
            remaining.pop(0)
            self.state.record_outbound(user_id)
            await asyncio.sleep(0.2)
        LOG.info("pending replies flushed for %s", user_id)

    def status_text(self) -> str:
        uptime = int(time.time() - self.state.started_at)
        self.state.prune_outbound()
        token_lines = []
        for user_id in sorted(self.state.context_tokens):
            ts = self.state.last_token_ts.get(user_id)
            ts_str = time.strftime("%m-%d %H:%M", time.localtime(ts)) if ts else "未知"
            token_lines.append(f"  {user_id[:16]}…: 令牌时间 {ts_str}, 24h发送 {self.state.outbound_count_24h(user_id)} 条")
        pending_total = sum(len(v) for v in self.state.pending_replies.values())
        return (
            "agy-wechat 运行中\n"
            f"会话ID: {self.state.conversation_id or '（未创建，下条消息新建）'}\n"
            f"模型: {self.state.model or '默认'}\n"
            f"思考等级: {self.state.effort or '默认'}\n"
            f"白名单: {len(self.whitelist)} 人\n"
            f"运行时长: {uptime // 3600}h{(uptime % 3600) // 60}m\n"
            f"待补发队列: {pending_total} 条\n"
            "用户追踪:\n" + ("\n".join(token_lines) or "  （无）")
        )

    # -- silent idle auto-compact ------------------------------------------

    @staticmethod
    def _audit_conv(conv_id: str | None) -> str:
        """Truncate a conversation id to 8 chars for the audit log."""
        return (conv_id or "none")[:8]

    @staticmethod
    def _audit_err(err: Any) -> str:
        """Collapse an error to a short single-line token for the audit log."""
        text = " ".join(str(err or "").split())
        return (text[:120] or "unknown")

    def _audit(self, msg: str, *args: Any) -> None:
        """Emit one structured audit line; never let logging break the loop."""
        try:
            self.audit_log.info(msg, *args)
        except Exception:  # noqa: BLE001
            LOG.debug("auto-compact audit write failed", exc_info=True)

    def _conv_key(self) -> str:
        return (self.state.conversation_id or "").strip() or AUTO_COMPACT_PENDING_KEY

    def _transcript_path(self, conv_id: str | None) -> Path | None:
        if self._transcript_override:
            return Path(self._transcript_override)
        if not conv_id:
            return None
        root = os.environ.get("AGY_TRANSCRIPT_DIR") or self.cfg.get(
            "transcript_dir"
        )
        base = Path(str(root)) if root else DEFAULT_TRANSCRIPT_ROOT
        return base / conv_id / TRANSCRIPT_RELATIVE

    def _transcript_size(self, conv_id: str | None) -> int:
        path = self._transcript_path(conv_id)
        if path is None:
            return 0
        try:
            return max(0, int(path.stat().st_size))
        except OSError:
            return 0

    def _key_conv_id(self, key: str) -> str | None:
        return None if key == AUTO_COMPACT_PENDING_KEY else key

    def _new_compact_record(self, key: str) -> dict[str, Any]:
        return {
            "turns_since_compact": 0,
            "last_compact_transcript_bytes": self._transcript_size(
                self._key_conv_id(key)
            ),
            "last_compact_ts": 0.0,
            "last_activity_ts": 0.0,
            "consecutive_compact_failures": 0,
            "auto_compact_paused": False,
        }

    def _get_ac_state(self, key: str | None = None) -> dict[str, Any]:
        key = key or self._conv_key()
        st = self.state.auto_compact.get(key)
        if st is None:
            st = self._new_compact_record(key)
            self.state.auto_compact[key] = st
            self.state.save()
        return st

    def _reset_auto_compact(
        self,
        key: str | None = None,
        *,
        mark_compact: bool = False,
        reset_activity: bool = False,
    ) -> dict[str, Any]:
        key = key or self._conv_key()
        size = self._transcript_size(self._key_conv_id(key))
        now = time.time()
        st = self.state.auto_compact.get(key) or self._new_compact_record(key)
        st.update(
            {
                "turns_since_compact": 0,
                "last_compact_transcript_bytes": size,
                "consecutive_compact_failures": 0,
                "auto_compact_paused": False,
            }
        )
        if reset_activity:
            st["last_activity_ts"] = 0.0
        if mark_compact:
            st["last_compact_ts"] = now
        self.state.auto_compact[key] = st
        self.state.save()
        return st

    def _touch_activity(self) -> None:
        st = self._get_ac_state()
        st["last_activity_ts"] = time.time()
        self.state.save()

    def _record_turn(self) -> None:
        st = self._get_ac_state()
        st["turns_since_compact"] = int(st.get("turns_since_compact") or 0) + 1
        st["last_activity_ts"] = time.time()
        self.state.save()

    def _ac_summary(self) -> dict[str, Any]:
        key = self._conv_key()
        st = self.state.auto_compact.get(key)
        if st is None:
            st = self._new_compact_record(key)
        size = self._transcript_size(self._key_conv_id(key))
        baseline = int(st.get("last_compact_transcript_bytes") or 0)
        if size < baseline:
            delta = 0
        else:
            delta = size - baseline
        return {
            "enabled": bool(self.acfg["enabled"]),
            "conversation": self._key_conv_id(key) or "pending",
            "paused": bool(st.get("auto_compact_paused")),
            "turns_since_compact": int(st.get("turns_since_compact") or 0),
            "turns_threshold": int(self.acfg["turns"]),
            "delta_bytes": delta,
            "delta_threshold_bytes": int(self.acfg["kb"]) * 1024,
            "consecutive_failures": int(
                st.get("consecutive_compact_failures") or 0
            ),
            "last_compact_ts": float(st.get("last_compact_ts") or 0),
            "last_activity_ts": float(st.get("last_activity_ts") or 0),
        }

    async def _auto_compact_tick(self, now: float | None = None) -> dict[str, Any]:
        """Run one auto-compact evaluation. Returns a small result dict.

        Triggering uses transcript *growth since the last compact* (delta),
        never the raw file size, so append-only transcripts cannot loop.
        """
        now = time.time() if now is None else now
        cfg = self.acfg
        if not cfg["enabled"]:
            return {"triggered": False, "reason": "disabled"}
        key = self._conv_key()
        conv_id = self._key_conv_id(key)
        st = self._get_ac_state(key)
        if st.get("auto_compact_paused"):
            return {"triggered": False, "reason": "paused"}
        last_compact_ts = float(st.get("last_compact_ts") or 0)
        if last_compact_ts and now - last_compact_ts < cfg["cooldown_sec"]:
            return {"triggered": False, "reason": "cooldown"}
        last_activity_ts = float(st.get("last_activity_ts") or 0)
        if last_activity_ts and now - last_activity_ts < cfg["idle_sec"]:
            return {"triggered": False, "reason": "active"}
        if self._agy_lock.locked():
            return {"triggered": False, "reason": "agy_busy"}
        if any(not q.empty() for q in self._queues.values()):
            return {"triggered": False, "reason": "queue_busy"}
        if not conv_id:
            return {"triggered": False, "reason": "no_conversation"}

        size = self._transcript_size(conv_id)
        baseline = int(st.get("last_compact_transcript_bytes") or 0)
        if size < baseline:
            # Transcript rotated/replaced: re-baseline without triggering.
            st["last_compact_transcript_bytes"] = size
            self.state.save()
            return {"triggered": False, "reason": "rotated"}
        delta = max(0, size - baseline)
        turns = int(st.get("turns_since_compact") or 0)
        if turns < cfg["turns"] and delta < cfg["kb"] * 1024:
            return {"triggered": False, "reason": "below_threshold"}

        acquired = False
        try:
            await asyncio.wait_for(self._agy_lock.acquire(), timeout=2.0)
            acquired = True
        except asyncio.TimeoutError:
            return {"triggered": False, "reason": "agy_busy"}
        if any(not q.empty() for q in self._queues.values()):
            if acquired:
                self._agy_lock.release()
            return {"triggered": False, "reason": "queue_busy"}

        audio_conv = self._audit_conv(conv_id)
        before_bytes = size
        trigger_reason = "turns" if turns >= cfg["turns"] else "delta"
        LOG.info(
            "auto-compact trigger conv=%s turns=%d delta=%d bytes (threshold %d/%d)",
            conv_id,
            turns,
            delta,
            cfg["turns"],
            cfg["kb"] * 1024,
        )
        self._audit(
            "event=auto_compact_start trigger=auto conv=%s reason=%s "
            "turns=%d delta_bytes=%d before_bytes=%d",
            audio_conv,
            trigger_reason,
            turns,
            delta,
            before_bytes,
        )
        t_start = time.monotonic()
        try:
            result = await self.run_agy(
                AUTO_COMPACT_PROMPT,
                conv_id,
                timeout=min(self.agy_timeout, 900.0),
            )
        except Exception as exc:  # noqa: BLE001
            LOG.warning("auto-compact run failed: %s", exc)
            result = {"status": "ERROR", "response": "", "error": str(exc)}
        finally:
            if acquired and self._agy_lock.locked():
                self._agy_lock.release()

        elapsed = max(0.0, time.monotonic() - t_start)
        status = str(result.get("status") or "").upper()
        ok = bool(result) and status not in ("ERROR", "TIMEOUT")
        if ok:
            st["turns_since_compact"] = 0
            st["consecutive_compact_failures"] = 0
            st["last_compact_ts"] = now
            after_bytes = self._transcript_size(conv_id)
            st["last_compact_transcript_bytes"] = after_bytes
            self.state.save()
            LOG.info("auto-compact succeeded conv=%s", conv_id)
            self._audit(
                "event=auto_compact_done trigger=auto conv=%s elapsed_s=%.2f "
                "before_bytes=%d after_bytes=%d saved_bytes=%d",
                audio_conv,
                elapsed,
                before_bytes,
                after_bytes,
                before_bytes - after_bytes,
            )
            return {"triggered": True, "ok": True, "reason": "compacted"}

        failures = int(st.get("consecutive_compact_failures") or 0) + 1
        st["consecutive_compact_failures"] = failures
        if failures >= cfg["max_failures"]:
            st["auto_compact_paused"] = True
        self.state.save()
        paused = bool(st.get("auto_compact_paused"))
        LOG.warning(
            "auto-compact failed conv=%s failures=%d/%d paused=%s",
            conv_id,
            failures,
            cfg["max_failures"],
            paused,
        )
        err_detail = result.get("error") or status or "unknown"
        self._audit(
            "event=auto_compact_failed trigger=auto conv=%s elapsed_s=%.2f "
            "failures=%d/%d paused=%s err=%s",
            audio_conv,
            elapsed,
            failures,
            cfg["max_failures"],
            paused,
            self._audit_err(err_detail),
        )
        return {
            "triggered": True,
            "ok": False,
            "reason": "failed",
            "failures": failures,
            "paused": paused,
        }

    async def auto_compact_loop(self) -> None:
        while not self._stop.is_set():
            try:
                await self._auto_compact_tick()
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                LOG.exception("auto-compact checker error: %s", exc)
            try:
                await asyncio.wait_for(
                    self._stop.wait(), timeout=AUTO_COMPACT_CHECK_INTERVAL
                )
            except asyncio.TimeoutError:
                pass

    # -- slash command handlers ---------------------------------------------

    async def dispatch_command(self, user_id: str, cmd: str, arg: str) -> bool:
        cmd = cmd.strip().lower()
        if cmd in ("/help", "/帮助"):
            await self.reply(user_id, HELP_TEXT)
            return True
        if cmd in ("/status", "/状态"):
            await self.reply(user_id, self.status_text())
            return True
        if cmd in ("/new", "/新会话"):
            async with self._lock:
                self.state.conversation_id = None
                self.state.save()
            self._reset_auto_compact(
                AUTO_COMPACT_PENDING_KEY, reset_activity=True
            )
            await self.reply(user_id, "已开启新会话，请发送下一条消息。")
            return True
        if cmd == "/model":
            await self.cmd_model(user_id, arg)
            return True
        if cmd == "/effort":
            await self.cmd_effort(user_id, arg)
            return True
        if cmd == "/usage":
            await self.cmd_usage(user_id)
            return True
        if cmd == "/list":
            await self.cmd_list(user_id)
            return True
        if cmd == "/switch":
            await self.cmd_switch(user_id, arg)
            return True
        if cmd == "/compact":
            # Manual compact: reset the silent auto-compact counters/baseline,
            # then let the command pass through to agy untouched.
            key = self._conv_key()
            conv_id = self._key_conv_id(key)
            st = self._get_ac_state(key)
            size = self._transcript_size(conv_id)
            baseline = int(st.get("last_compact_transcript_bytes") or 0)
            self._audit(
                "event=manual_compact_reset trigger=manual conv=%s "
                "turns=%d delta_bytes=%d",
                self._audit_conv(conv_id),
                int(st.get("turns_since_compact") or 0),
                max(0, size - baseline),
            )
            self._reset_auto_compact(mark_compact=True)
            return False
        # /compact and unknown slash commands pass through to agy untouched.
        return False

    @staticmethod
    def model_alias(mid: str, disp: str) -> str:
        m = re.match(r"^(.*?)-(low|medium|xhigh|high|max)$", mid)
        if not m:
            return disp
        base, eff = m.group(1), m.group(2)
        extra: list[str] = []
        family = base.split("-")[-1] if base.startswith("gemini-4-") else ""
        if family in MODEL_FAMILY_CN:
            extra.append(MODEL_FAMILY_CN[family])
        extra.append(f"思考{EFFORT_CN[eff]}")
        return f"{disp}（{'·'.join(extra)}）"

    @staticmethod
    def parse_models_output(text: str) -> list[tuple[str, str]]:
        models: list[tuple[str, str]] = []
        for line in text.splitlines():
            if "\t" not in line:
                continue
            mid, disp = line.split("\t", 1)
            mid = mid.strip()
            disp = disp.strip() or mid
            if mid:
                models.append((mid, disp))
        return models

    async def fetch_models(self) -> list[tuple[str, str]]:
        proc = await asyncio.create_subprocess_exec(
            self.agy_bin,
            "models",
            cwd=self.agy_cwd,
            env=agy_env(self.cfg, self.agy_bin),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return []
        return self.parse_models_output(stdout_b.decode("utf-8", "replace"))

    @staticmethod
    def parse_conversations(text: str) -> list[dict[str, str]]:
        convs: list[dict[str, str]] = []
        for line in text.splitlines():
            line = line.rstrip()
            first = line.split(" ", 1)[0].strip()
            if not UUID_RE.match(first):
                continue
            m = re.match(
                r"^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", line
            )
            if not m:
                continue
            convs.append(
                {
                    "id": m.group(1),
                    "size": f"{m.group(2)} {m.group(3)}",
                    "modified": f"{m.group(4)} {m.group(5)}",
                    "status": m.group(6),
                    "title": m.group(7).strip(),
                }
            )
        return convs

    async def _run_agy_sub(self, *cli_args: str, timeout: float = 120) -> str:
        proc = await asyncio.create_subprocess_exec(
            self.agy_bin,
            *cli_args,
            cwd=self.agy_cwd,
            env=agy_env(self.cfg, self.agy_bin),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_b, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return ""
        return stdout_b.decode("utf-8", "replace")

    async def cmd_model(self, user_id: str, arg: str) -> None:
        arg = arg.strip()
        if not arg:
            models = await self.fetch_models()
            if not models:
                await self.reply(user_id, "获取模型列表失败，请稍后再试。")
                return
            lines = ["可用模型（/model <编号> 切换）："]
            for i, (mid, disp) in enumerate(models, 1):
                lines.append(f"{i}. {mid} — {self.model_alias(mid, disp)}")
            lines.append(f"当前模型: {self.state.model or '默认'}")
            lines.append("恢复默认: /model default")
            await self.reply(user_id, "\n".join(lines))
            return
        if arg.lower() == "default":
            async with self._lock:
                self.state.model = ""
                self.state.save()
            await self.reply(user_id, "已恢复默认模型。")
            return
        models = await self.fetch_models()
        if not models:
            await self.reply(user_id, "获取模型列表失败，请稍后再试。")
            return
        chosen = ""
        if arg.isdigit():
            idx = int(arg)
            if 1 <= idx <= len(models):
                chosen = models[idx - 1][0]
        if not chosen:
            low = arg.lower()
            exact = [mid for mid, _ in models if mid.lower() == low]
            if exact:
                chosen = exact[0]
            else:
                sub = [mid for mid, _ in models if low in mid.lower()]
                if len(sub) == 1:
                    chosen = sub[0]
                elif len(sub) > 1:
                    await self.reply(user_id, "匹配到多个模型，请使用完整模型名。")
                    return
        if not chosen:
            await self.reply(user_id, f"未找到模型: {arg}\n发送 /model 查看可用列表。")
            return
        async with self._lock:
            self.state.model = chosen
            self.state.save()
        await self.reply(user_id, f"模型已切换为: {chosen}")

    async def cmd_effort(self, user_id: str, arg: str) -> None:
        arg = arg.strip().lower()
        if not arg:
            cur = self.state.effort or "default"
            await self.reply(
                user_id,
                f"当前思考等级: {cur}\n"
                f"用法: /effort <low|medium|high|xhigh|max|default>\n"
                "（低/中/高/超高/最高，default 恢复默认）",
            )
            return
        if arg != "default" and arg not in EFFORT_CHOICES:
            await self.reply(user_id, "无效等级，可选: low|medium|high|xhigh|max|default")
            return
        async with self._lock:
            self.state.effort = "" if arg == "default" else arg
            self.state.save()
        await self.reply(user_id, f"思考等级已设为: {arg}")

    async def cmd_usage(self, user_id: str) -> None:
        total, conv_size = await self.conversation_usage()
        self.state.prune_outbound()
        total_out = sum(
            self.state.outbound_count_24h(u) for u in self.state.outbound_24h
        )
        lines = [
            "用量概况：",
            f"当前模型: {self.state.model or '默认'}",
            f"思考等级: {self.state.effort or '默认'}",
            f"会话ID: {self.state.conversation_id or '（未创建）'}",
        ]
        if conv_size:
            lines.append(f"当前会话体积: {conv_size}")
        if total:
            lines.append(f"历史会话: {total}")
        lines.append(f"24h微信发送: {total_out} 条")
        lines.append("注: Google 实时配额无 CLI 查询接口。")
        await self.reply(user_id, "\n".join(lines))

    async def conversation_usage(self) -> tuple[str, str]:
        text = await self._run_agy_sub("conversations", "list", "--limit", "0", "--sort", "age")
        total = ""
        conv_size = ""
        conv_id = (self.state.conversation_id or "").lower()
        for line in text.splitlines():
            if line.startswith("Saved conversations:") and not total:
                total = line.removeprefix("Saved conversations:").strip()
            parts = line.split(" ", 1)
            if conv_id and parts and UUID_RE.match(parts[0]) and parts[0].lower() == conv_id:
                m = re.match(r"^\S+\s+(\S+\s+\S+)\s", line)
                if m:
                    conv_size = m.group(1)
        return total, conv_size

    async def cmd_list(self, user_id: str) -> None:
        text = await self._run_agy_sub("conversations", "list", "--limit", "10", "--sort", "age")
        convs = self.parse_conversations(text)
        if not convs:
            await self.reply(user_id, "暂无历史会话。")
            return
        self.state.recent_conversations = [
            {"id": c["id"], "title": c["title"]} for c in convs
        ]
        self.state.save()
        lines = ["最近会话（/switch <编号> 切回）："]
        for i, c in enumerate(convs, 1):
            mark = " ←当前" if c["id"] == self.state.conversation_id else ""
            title = c["title"][:40] or c["id"]
            lines.append(f"{i}. {title}（{c['size']}, {c['modified']}）{mark}")
        await self.reply(user_id, "\n".join(lines))

    async def cmd_switch(self, user_id: str, arg: str) -> None:
        arg = arg.strip()
        if not arg:
            await self.reply(user_id, "用法: /switch <编号或会话ID>（先 /list 查看编号）")
            return
        target: dict[str, str] | None = None
        if arg.isdigit():
            idx = int(arg)
            convs = self.state.recent_conversations
            if 1 <= idx <= len(convs):
                target = convs[idx - 1]
        if target is None:
            for c in self.state.recent_conversations:
                if c["id"].lower().startswith(arg.lower()):
                    target = c
                    break
        if target is None and UUID_RE.match(arg):
            target = {"id": arg, "title": ""}
        if target is None:
            await self.reply(user_id, "未找到该会话，请先发送 /list 刷新列表。")
            return
        async with self._lock:
            self.state.conversation_id = target["id"]
            self.state.save()
        self._reset_auto_compact(target["id"])
        title = target["title"] or target["id"]
        await self.reply(user_id, f"已切换到会话: {title}\nID: {target['id']}")

    async def handle(self, msg: dict[str, Any]) -> None:
        user_id = str(msg.get("from_user_id", "")).strip()
        if not user_id or user_id not in self.whitelist:
            LOG.info("ignored non-whitelisted message from %s", user_id or "unknown")
            return
        context_token = str(msg.get("context_token", "")).strip()
        if context_token and self.state.context_tokens.get(user_id) != context_token:
            self.state.context_tokens[user_id] = context_token
            self.state.save()
        if context_token:
            self.state.last_token_ts[user_id] = time.time()
            self.state.save()
        token = self.state.context_tokens.get(user_id, "")
        if not token:
            LOG.warning("no context token for whitelisted user %s", user_id)
            return
        # Remember the last live chat so job callbacks are never lost.
        self.state.last_active_chat = user_id
        self.state.last_active_ts = time.time()
        self.state.save()
        self._touch_activity()

        texts: list[str] = []
        media_paths: list[str] = []
        for item in msg.get("item_list", []) or []:
            if not isinstance(item, dict):
                continue
            itype = int(item.get("type") or 0)
            if itype == 1:
                texts.append(str(item.get("text_item", {}).get("text", "")))
                continue
            voice = item.get("voice_item")
            if itype == 3 and isinstance(voice, dict) and voice.get("text"):
                texts.append(str(voice["text"]))
            if itype == 2 and isinstance(item.get("image_item"), dict):
                media = dict(item["image_item"])
                dest = await self.client.download_media(
                    media, dest_name=f"image_{user_id[:8]}.jpg"
                )
                if dest:
                    media_paths.append(str(dest))
            elif itype == 3 and isinstance(voice, dict):
                dest = await self.client.download_media(
                    media=voice, dest_name=f"voice_{user_id[:8]}.silk"
                )
                if dest:
                    media_paths.append(str(dest))
            elif itype == 4 and isinstance(item.get("file_item"), dict):
                media = dict(item["file_item"])
                name = str(
                    media.get("file_name") or media.get("name") or f"file_{user_id[:8]}.bin"
                )
                dest = await self.client.download_media(media, dest_name=name)
                if dest:
                    media_paths.append(str(dest))
            elif itype == 5 and isinstance(item.get("video_item"), dict):
                media = dict(item["video_item"])
                dest = await self.client.download_media(
                    media, dest_name=f"video_{user_id[:8]}.mp4"
                )
                if dest:
                    media_paths.append(str(dest))
        text = "\n".join(t for t in texts if t.strip()).strip()
        if media_paths:
            text = (text + "\n" if text else "") + "\n".join(
                f"[附件（仅路径）：{p}]" for p in media_paths
            )
        if not text:
            return

        await self.flush_pending(user_id)

        stripped = text.strip()
        manual_compact = False
        if stripped.startswith("/"):
            parts = re.split(r"\s+", stripped, maxsplit=1)
            cmd = parts[0].lower()
            arg = parts[1].strip() if len(parts) > 1 else ""
            manual_compact = cmd == "/compact"
            if await self.dispatch_command(user_id, cmd, arg):
                return

        # Global agy lock (not the state lock) guarantees no overlapping
        # `agy -p` processes even across different chats.
        async with self._agy_lock:
            async with TypingSession(self.client, user_id, token):
                result = await self.run_agy(text, self.state.conversation_id)
        async with self._lock:
            conv_id = str(result.get("conversation_id") or "").strip()
            if conv_id and conv_id != self.state.conversation_id:
                self.state.conversation_id = conv_id
                self.state.save()
            image_path = str(result.get("image_path") or "").strip()
            response = str(result.get("response") or "").strip()
            if not response:
                response = f"agy 无文本回复（status={result.get('status')}）。"
        if manual_compact:
            # Manual /compact already ran (baseline = post-compact size).
            self._reset_auto_compact(mark_compact=True)
        else:
            self._record_turn()
        if image_path and Path(image_path).is_file():
            await self.send_or_queue_image(user_id, image_path, response)
        else:
            await self.reply(user_id, response)

    # -- loopback callback server ------------------------------------------

    def _load_or_create_callback_token(self) -> str:
        path = self.callback_token_path
        try:
            token = path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            token = ""
        except OSError as exc:
            LOG.error("cannot read callback token %s: %s", path, exc)
            token = ""
        if not token:
            token = secrets.token_urlsafe(32)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(path.suffix + ".tmp")
                tmp.write_text(token + "\n", encoding="utf-8")
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
                LOG.info("generated callback token at %s", path)
            except OSError as exc:
                LOG.error("cannot persist callback token %s: %s", path, exc)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return token

    def _authorized(self, request: web.Request) -> bool:
        token = request.headers.get("X-Callback-Token", "").strip()
        if not token:
            auth = request.headers.get("Authorization", "").strip()
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        return bool(token) and hmac.compare_digest(token, self._callback_token)

    async def _http_health(self, _request: web.Request) -> web.Response:
        return web.json_response(
            {
                "ok": True,
                "service": "agy-wechat",
                "workers": len(self._workers),
                "agy_busy": self._agy_lock.locked(),
                "last_active_chat": bool(self.state.last_active_chat),
                "auto_compact": self._ac_summary(),
            }
        )

    async def _http_job_done(self, request: web.Request) -> web.Response:
        if not self._authorized(request):
            LOG.warning("callback rejected: bad/missing token from %s", request.remote)
            return web.json_response({"ok": False, "error": "unauthorized"}, status=401)
        try:
            payload = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"ok": False, "error": "invalid json"}, status=400)
        if not isinstance(payload, dict):
            return web.json_response({"ok": False, "error": "invalid payload"}, status=400)
        job = self._normalize_callback_payload(payload)
        chat = await self.enqueue_callback(job)
        return web.json_response(
            {"ok": True, "queued": True, "job_id": job["job_id"], "chat": chat},
            status=202,
        )

    @staticmethod
    def _normalize_callback_payload(payload: dict[str, Any]) -> dict[str, Any]:
        def _int_or_none(value: Any) -> int | None:
            try:
                return int(value)
            except (TypeError, ValueError):
                return None

        try:
            elapsed = float(payload.get("elapsed") or 0)
        except (TypeError, ValueError):
            elapsed = 0.0
        summary = str(payload.get("summary") or "").strip()
        if len(summary) > 6000:
            summary = summary[-6000:]
        return {
            "job_id": str(payload.get("job_id") or f"job-{uuid.uuid4().hex[:10]}").strip(),
            "exit_code": _int_or_none(payload.get("exit_code")),
            "elapsed": elapsed,
            "log_path": str(payload.get("log_path") or "").strip(),
            "summary": summary,
            "chat_id": str(payload.get("chat_id") or "").strip(),
        }

    async def start_callback_server(self, port: int | None = None) -> int:
        app = web.Application()
        app.router.add_get("/healthz", self._http_health)
        app.router.add_post("/internal/job-done", self._http_job_done)
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        bind_port = self.callback_port if port is None else int(port)
        site = web.TCPSite(runner, CALLBACK_HOST, bind_port)
        await site.start()
        actual = bind_port
        server = getattr(site, "_server", None)
        sockets = getattr(server, "sockets", None) if server is not None else None
        if sockets:
            try:
                actual = int(sockets[0].getsockname()[1])
            except (OSError, IndexError, TypeError):
                pass
        self._callback_runner = runner
        self._callback_port_actual = actual
        LOG.info(
            "callback server listening on http://%s:%d/internal/job-done (token file %s)",
            CALLBACK_HOST,
            actual,
            self.callback_token_path,
        )
        return actual

    async def stop_callback_server(self) -> None:
        if self._callback_runner is not None:
            await self._callback_runner.cleanup()
            self._callback_runner = None

    @staticmethod
    def _callback_prompt(job: dict[str, Any]) -> str:
        code = job.get("exit_code")
        outcome = "成功" if code == 0 else ("失败" if code is not None else "未知")
        summary = job.get("summary") or "（无摘要）"
        return (
            "【系统回调｜后台任务完成】\n"
            "这是内部系统消息，不是用户发言。请用简洁中文向用户汇报，"
            "不要提及本系统消息，也不要开启新任务。\n"
            f"任务ID: {job.get('job_id')}\n"
            f"退出码: {code if code is not None else '未知'}（{outcome}）\n"
            f"耗时: {job.get('elapsed', 0):.1f}s\n"
            f"日志: {job.get('log_path') or '（无）'}\n"
            "日志末尾摘要:\n"
            f"{summary}\n\n"
            "请输出 3-6 行中文结论；若失败，补一句关键错误与建议的下一步。"
        )

    @staticmethod
    def _raw_callback_report(job: dict[str, Any]) -> str:
        code = job.get("exit_code")
        outcome = "成功" if code == 0 else ("失败" if code is not None else "未知")
        summary = (job.get("summary") or "（无摘要）").strip()
        if len(summary) > 1500:
            summary = summary[-1500:]
        lines = [
            "【后台任务完成】",
            f"任务: {job.get('job_id')}",
            f"结果: {outcome}（exit {code if code is not None else '未知'}）",
            f"耗时: {job.get('elapsed', 0):.1f}s",
        ]
        if job.get("log_path"):
            lines.append(f"日志: {job['log_path']}")
        lines.append("摘要:")
        lines.append(summary)
        return "\n".join(lines)

    async def _handle_callback_job(self, job: dict[str, Any]) -> None:
        target = str(job.get("chat_id") or "").strip() or self.state.last_active_chat
        if not target:
            LOG.warning("callback job %s has no target chat; result dropped", job.get("job_id"))
            return
        woke = False
        try:
            await asyncio.wait_for(self._agy_lock.acquire(), timeout=self.callback_lock_wait)
        except asyncio.TimeoutError:
            LOG.warning(
                "callback job %s: agy busy >%.0fs; using direct fallback",
                job.get("job_id"),
                self.callback_lock_wait,
            )
        else:
            try:
                result = await self.run_agy(
                    self._callback_prompt(job),
                    self.state.conversation_id,
                    timeout=self.callback_wake_timeout,
                )
                response = str(result.get("response") or "").strip()
                if result.get("status") not in ("ERROR", "TIMEOUT") and response:
                    await self.reply(target, response)
                    woke = True
                else:
                    LOG.warning(
                        "callback job %s: agy wake failed status=%s",
                        job.get("job_id"),
                        result.get("status"),
                    )
            except Exception as exc:  # noqa: BLE001
                LOG.warning("callback job %s: agy wake error: %s", job.get("job_id"), exc)
            finally:
                if self._agy_lock.locked():
                    self._agy_lock.release()
        if not woke:
            LOG.info("callback job %s: direct fallback push to %s", job.get("job_id"), target)
            await self.reply(target, self._raw_callback_report(job))

    async def poll_loop(self) -> None:
        backoff = 2.0
        while not self._stop.is_set():
            try:
                data = await self.client.get_updates(self.state.sync_buf)
            except asyncio.CancelledError:
                break
            except Exception as exc:  # noqa: BLE001
                LOG.warning("getupdates error: %s; retry in %.0fs", exc, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60.0)
                continue

            ret = int(data.get("ret") or 0)
            errcode = int(data.get("errcode") or 0)
            if ret in SESSION_EXPIRED_RETS or errcode in SESSION_EXPIRED_RETS:
                LOG.error(
                    "iLink session expired (ret=%s errcode=%s): QR re-login required. "
                    "Backing off %.0fs — run the QR login flow to refresh the token.",
                    ret or errcode,
                    errcode,
                    SESSION_EXPIRED_BACKOFF,
                )
                await asyncio.sleep(SESSION_EXPIRED_BACKOFF)
                continue
            if ret != 0 or errcode != 0:
                LOG.warning(
                    "getupdates rejected ret=%s errcode=%s errmsg=%s; retry in %.0fs",
                    ret,
                    errcode,
                    str(data.get("errmsg", ""))[:120],
                    backoff,
                )
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60.0)
                continue

            backoff = 2.0
            if "longpolling_timeout_ms" in data:
                if self.client.set_long_poll_timeout_ms(data.get("longpolling_timeout_ms")):
                    LOG.debug(
                        "server longpolling_timeout_ms=%.1fs",
                        self.client.long_poll_timeout,
                    )
            new_buf = str(data.get("get_updates_buf") or "").strip()
            if new_buf:
                self.state.sync_buf = new_buf
            msgs = data.get("msgs")
            if isinstance(msgs, list):
                for msg in msgs:
                    if self._stop.is_set():
                        break
                    if isinstance(msg, dict):
                        event = str(msg.get("message_type") or "").lower()
                        if event in ("notifystart", "notifystop"):
                            LOG.info("lifecycle event from server: %s", event)
                            continue
                        try:
                            await self.enqueue_message(msg)
                        except Exception as exc:  # noqa: BLE001
                            LOG.exception("enqueue message failed: %s", exc)
            self.state.save()

    async def run(self) -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(sig, self._stop.set)
            except NotImplementedError:
                pass
        LOG.info(
            "agy-wechat starting: whitelist=%d conversation=%s pending=%d",
            len(self.whitelist),
            self.state.conversation_id or "new",
            sum(len(v) for v in self.state.pending_replies.values()),
        )
        self._audit(
            "event=startup enabled=%s turns_threshold=%d kb_threshold=%d "
            "idle_s=%g cooldown_s=%g max_failures=%d",
            "true" if self.acfg["enabled"] else "false",
            self.acfg["turns"],
            self.acfg["kb"],
            self.acfg["idle_sec"],
            self.acfg["cooldown_sec"],
            self.acfg["max_failures"],
        )
        try:
            await self.start_callback_server()
        except Exception as exc:  # noqa: BLE001
            LOG.error("callback server failed to start (WeChat still works): %s", exc)
        try:
            status = await self.client.notify_start()
            if int(status.get("ret") or 0) != 0:
                LOG.warning("notifyStart rejected ret=%s", status.get("ret"))
        except Exception as exc:  # noqa: BLE001
            LOG.warning("notifyStart unsupported/failed (non-fatal): %s", exc)
        if self.acfg["enabled"]:
            self._auto_compact_task = asyncio.create_task(self.auto_compact_loop())
            LOG.info(
                "auto-compact checker started (turns=%d kb=%d idle=%.0fs cooldown=%.0fs max_failures=%d)",
                self.acfg["turns"],
                self.acfg["kb"],
                self.acfg["idle_sec"],
                self.acfg["cooldown_sec"],
                self.acfg["max_failures"],
            )
        try:
            await self.poll_loop()
        finally:
            self._stop.set()
            if self._auto_compact_task is not None:
                self._auto_compact_task.cancel()
                await asyncio.gather(
                    self._auto_compact_task, return_exceptions=True
                )
                self._auto_compact_task = None
            for task in list(self._workers.values()):
                task.cancel()
            if self._workers:
                await asyncio.gather(*self._workers.values(), return_exceptions=True)
            try:
                status = await self.client.notify_stop()
                if int(status.get("ret") or 0) != 0:
                    LOG.warning("notifyStop rejected ret=%s", status.get("ret"))
            except Exception as exc:  # noqa: BLE001
                LOG.warning("notifyStop unsupported/failed (non-fatal): %s", exc)
            await self.stop_callback_server()
            await self.client.close()
            self.state.save()
            LOG.info("agy-wechat stopped")


# ---------------------------------------------------------------------------
# QR login CLI (official POST get_bot_qrcode + GET get_qrcode_status)
# ---------------------------------------------------------------------------

def login_headers(
    version: str, route_tag: str, *, post: bool
) -> dict[str, str]:
    headers = {
        "iLink-App-Id": APP_ID,
        "iLink-App-ClientVersion": encode_client_version_header(version),
    }
    if route_tag:
        headers["SKRouteTag"] = route_tag
    if post:
        headers["Content-Type"] = "application/json"
        headers["AuthorizationType"] = "ilink_bot_token"
        headers["X-WECHAT-UIN"] = base64.b64encode(
            str(random.getrandbits(32)).encode("utf-8")
        ).decode("utf-8")
    return headers


def _unwrap_login_payload(data: dict[str, Any]) -> dict[str, Any]:
    merged = dict(data)
    inner = data.get("data")
    if isinstance(inner, dict):
        merged.update(inner)
    credentials = merged.get("credentials")
    if isinstance(credentials, dict):
        for key, value in credentials.items():
            merged.setdefault(key, value)
    return merged


def render_qr_terminal(content: str, write: Any | None = None) -> None:
    """Render a QR with pure-Python Unicode blocks; always print the URL."""
    writer = write or (lambda chunk: (sys.stdout.write(chunk), sys.stdout.flush()))
    rendered = False
    try:
        import qrcode  # type: ignore

        qr = qrcode.QRCode(border=2, error_correction=qrcode.constants.ERROR_CORRECT_M)
        qr.add_data(content)
        qr.make(fit=True)
        matrix = qr.get_matrix()
        lines: list[str] = []
        for row_idx in range(0, len(matrix), 2):
            top = matrix[row_idx]
            bottom = matrix[row_idx + 1] if row_idx + 1 < len(matrix) else [False] * len(top)
            line = []
            for left, right in zip(top, bottom):
                if left and right:
                    line.append("██")
                elif left:
                    line.append("▀▀")
                elif right:
                    line.append("▄▄")
                else:
                    line.append("  ")
            lines.append("".join(line))
        writer("\n" + "\n".join(lines) + "\n")
        rendered = True
    except Exception:  # noqa: BLE001
        rendered = False
    if not rendered:
        writer("(qrcode package unavailable; use the URL below)\n")
    writer(f"QR URL: {content}\n")


def persist_login_config(
    config_path: Path,
    *,
    bot_token: str,
    ilink_bot_id: str,
    baseurl: str,
    ilink_user_id: str,
) -> None:
    """Update config.json in place, preserving every unrelated live setting."""
    cfg = load_json(config_path, {})
    token = str(bot_token or "").strip()
    bot_id = str(ilink_bot_id or "").strip()
    user_id = str(ilink_user_id or "").strip()
    base = normalize_base_url(baseurl or cfg.get("base_url"))
    cfg["token"] = token
    cfg["bot_token"] = token
    cfg["base_url"] = base
    cfg["account_id"] = bot_id or cfg.get("account_id", "")
    cfg["ilink_bot_id"] = bot_id
    cfg["ilink_user_id"] = user_id
    if not cfg.get("cdn_base_url"):
        cfg["cdn_base_url"] = DEFAULT_CDN_BASE_URL
    save_json_atomic(config_path, cfg)


async def run_qr_login(
    *,
    config_path: Path | None = None,
    base_url: str = FIXED_LOGIN_BASE_URL,
    bot_type: str = DEFAULT_ILINK_BOT_TYPE,
    timeout_s: float = 600.0,
    cfg: dict[str, Any] | None = None,
    prompt: Any | None = None,
    output: Any | None = None,
    render: bool = True,
    sleep_func: Any | None = None,
    session_factory: Any | None = None,
) -> int:
    """Interactive QR login. Returns 0 on success/already-bound, non-zero on failure."""
    config_path = Path(config_path or CONFIG_PATH)
    cfg = cfg if cfg is not None else load_json(config_path, {})
    write = output or (lambda chunk: (sys.stdout.write(chunk), sys.stdout.flush()))
    ask = prompt or input
    sleep = sleep_func or asyncio.sleep
    version = normalize_channel_version(
        str(cfg.get("channel_version") or DEFAULT_CHANNEL_VERSION)
    )
    tag = resolve_route_tag(cfg)
    login_base = normalize_base_url(base_url)
    local_tokens: list[str] = []
    for candidate in (cfg.get("token"), cfg.get("bot_token")):
        value = str(candidate or "").strip()
        if value and value not in local_tokens:
            local_tokens.append(value)
    local_tokens = local_tokens[:10]

    session_factory = session_factory or (lambda: aiohttp.ClientSession())
    session = session_factory()
    owns_session = True
    try:
        async def fetch_qr() -> dict[str, Any]:
            url = append_route_tag(
                f"{login_base}/ilink/bot/get_bot_qrcode?bot_type={quote(str(bot_type))}",
                tag,
            )
            async with session.post(
                url,
                json={"local_token_list": local_tokens},
                headers=login_headers(version, tag, post=True),
                timeout=aiohttp.ClientTimeout(total=20),
            ) as resp:
                text = await resp.text()
                if resp.status >= 400:
                    raise RuntimeError(f"get_bot_qrcode HTTP {resp.status}: {text[:200]}")
                return _unwrap_login_payload(json.loads(text or "{}"))

        async def poll_status(poll_base: str, qrcode: str, verify_code: str | None) -> dict[str, Any]:
            endpoint = f"ilink/bot/get_qrcode_status?qrcode={quote(qrcode)}"
            if verify_code:
                endpoint += f"&verify_code={quote(verify_code)}"
            url = append_route_tag(f"{poll_base}/{endpoint}", tag)
            try:
                async with session.get(
                    url,
                    headers=login_headers(version, tag, post=False),
                    timeout=aiohttp.ClientTimeout(
                        total=QR_LONG_POLL_TIMEOUT_MS / 1000 + 5
                    ),
                ) as resp:
                    text = await resp.text()
                    if resp.status >= 400:
                        return {"status": "wait"}
                    return _unwrap_login_payload(json.loads(text or "{}"))
            except Exception:  # noqa: BLE001
                return {"status": "wait"}

        qr = await fetch_qr()
        qrcode = str(qr.get("qrcode") or "").strip()
        qr_content = str(qr.get("qrcode_img_content") or "").strip()
        if not qrcode and qr_content:
            parsed = urlparse(qr_content)
            qrcode = dict(parse_qsl(parsed.query)).get("qrcode", "").strip()
        if not qrcode or not qr_content:
            write("Login failed: server returned no qrcode/qrcode_img_content.\n")
            return 2
        write("Scan the QR code below with WeChat:\n")
        if render:
            render_qr_terminal(qr_content, write)
        else:
            write(f"QR URL: {qr_content}\n")

        polling_base = login_base
        pending_code: str | None = None
        refresh_count = 1
        deadline = time.monotonic() + max(30.0, float(timeout_s))
        while time.monotonic() < deadline:
            status_data = await poll_status(polling_base, qrcode, pending_code)
            status = str(status_data.get("status") or "").strip()

            if "need_verifycode" in status:
                code = str(
                    ask("Enter the digits shown on your phone to continue: ")
                ).strip()
                pending_code = code or None
                continue
            if status == "wait":
                await sleep(1)
                continue
            if status == "scaned":
                pending_code = None
                write("QR scanned; waiting for confirmation...\n")
                await sleep(1)
                continue
            if status == "scaned_but_redirect":
                redirect_host = str(status_data.get("redirect_host") or "").strip()
                if redirect_host:
                    target = (
                        redirect_host
                        if "://" in redirect_host
                        else f"https://{redirect_host}"
                    )
                    polling_base = normalize_base_url(target)
                    write(f"Redirecting QR polling to {polling_base}...\n")
                await sleep(1)
                continue
            if status in ("expired", "verify_code_blocked"):
                pending_code = None
                refresh_count += 1
                if refresh_count > QR_MAX_REFRESH_COUNT:
                    write("Login stopped: QR expired too many times.\n")
                    return 2
                write(f"QR expired; refreshing ({refresh_count}/{QR_MAX_REFRESH_COUNT})...\n")
                qr = await fetch_qr()
                qrcode = str(qr.get("qrcode") or "").strip()
                qr_content = str(qr.get("qrcode_img_content") or "").strip()
                if not qrcode or not qr_content:
                    write("Login failed: could not refresh QR code.\n")
                    return 2
                if render:
                    render_qr_terminal(qr_content, write)
                else:
                    write(f"QR URL: {qr_content}\n")
                continue
            if status == "binded_redirect":
                write("This bot is already bound; existing credentials are still valid.\n")
                return 0
            if status == "confirmed":
                bot_token = str(status_data.get("bot_token") or "").strip()
                ilink_bot_id = str(status_data.get("ilink_bot_id") or "").strip()
                ilink_user_id = str(status_data.get("ilink_user_id") or "").strip()
                baseurl = str(status_data.get("baseurl") or login_base).strip()
                if not bot_token or not ilink_bot_id:
                    write("Login failed: confirmed response missing credentials.\n")
                    return 2
                persist_login_config(
                    config_path,
                    bot_token=bot_token,
                    ilink_bot_id=ilink_bot_id,
                    baseurl=baseurl,
                    ilink_user_id=ilink_user_id,
                )
                write(
                    "Login successful. Credentials saved to "
                    f"{config_path} (account {ilink_bot_id}).\n"
                )
                return 0
            await sleep(1)
        write("Login timed out. Please run the login command again.\n")
        return 2
    except Exception as exc:  # noqa: BLE001
        LOG.error("login failed: %s", exc)
        write(f"Login failed: {exc}\n")
        return 2
    finally:
        if owns_session:
            await session.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Standalone iLink <-> agy WeChat bridge"
    )
    sub = parser.add_subparsers(dest="command")
    login = sub.add_parser("login", help="QR login and persist bot credentials")
    login.add_argument(
        "--config", default=str(CONFIG_PATH), help="config.json path to update"
    )
    login.add_argument(
        "--base-url", default=FIXED_LOGIN_BASE_URL, help="fixed iLink login base URL"
    )
    login.add_argument("--bot-type", default=DEFAULT_ILINK_BOT_TYPE)
    login.add_argument("--timeout", type=float, default=600.0)
    login.add_argument("--no-render", action="store_true", help="print URL only")
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
    )
    args = build_parser().parse_args(argv)
    if args.command == "login":
        return asyncio.run(
            run_qr_login(
                config_path=Path(args.config),
                base_url=args.base_url,
                bot_type=args.bot_type,
                timeout_s=args.timeout,
                render=not args.no_render,
            )
        )
    cfg = load_json(CONFIG_PATH, {})
    missing = [k for k in ("token", "base_url") if not cfg.get(k)]
    if missing:
        LOG.error("config.json missing required fields: %s", ", ".join(missing))
        return 2
    try:
        asyncio.run(Bridge(cfg).run())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
