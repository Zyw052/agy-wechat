#!/usr/bin/env python3
"""Standalone iLink <-> agy bridge for WeChat bot agy-Vivian.

Resilience features:
- Pending reply queue: unsent replies (ret=-2 / send failure) are persisted
  per-user in state.json and flushed on the user's next inbound message.
- Session expiry (ret=-14): clear ERROR log + 5-minute clean backoff.
- Protocol tracking: iLink-App-Id header, per-user last_token_ts and 24h
  outbound counter exposed via /状态.
- Basic media: inbound CDN download + AES decrypt to /tmp/agy-wechat-media/,
  outbound image upload via getuploadurl + CDN (text fallback on failure).
- Structured slash commands: /help /status /usage /model /effort /compact
  /new /list /switch (plus /状态 /新会话 aliases) with model/effort persisted
  in state.json and passed to agy -p.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import random
import re
import secrets
import signal
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"
STATE_PATH = BASE_DIR / "state.json"

MEDIA_DIR = Path("/tmp/agy-wechat-media")
SESSION_EXPIRED_RETS = {-14}
SEND_RETRYABLE_RETS = {-2}
OUTBOUND_WINDOW_SECONDS = 24 * 3600
SESSION_EXPIRED_BACKOFF = 300.0

CALLBACK_HOST = "127.0.0.1"
DEFAULT_CALLBACK_PORT = 18799
CALLBACK_TOKEN_PATH = BASE_DIR / ".callback_token"
CALLBACK_LOG_TAIL_LINES = 25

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


# ---------------------------------------------------------------------------
# AES helpers (CDN media encrypt/decrypt, CBC + PKCS7)
# ---------------------------------------------------------------------------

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
        self.started_at = time.time()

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
        self.base_url = str(cfg["base_url"]).rstrip("/")
        self.cdn_base_url = str(cfg.get("cdn_base_url", "")).rstrip("/")
        self.token = str(cfg["token"])
        self.api_timeout = max(10.0, int(cfg.get("api_timeout_ms", 120000)) / 1000)
        self.long_poll_timeout = max(5.0, int(cfg.get("long_poll_timeout_ms", 35000)) / 1000)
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

    def headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "AuthorizationType": "ilink_bot_token",
            "Authorization": f"Bearer {self.token}",
            "iLink-App-Id": "bot",
            "X-WECHAT-UIN": base64.b64encode(
                str(random.getrandbits(32)).encode("utf-8")
            ).decode("utf-8"),
        }

    def cdn_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/octet-stream",
            "iLink-App-Id": "bot",
        }

    async def request(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        sess = await self.session()
        url = f"{self.base_url}/{endpoint.lstrip('/')}"
        req_timeout = timeout if timeout is not None else self.api_timeout
        async with sess.post(
            url,
            json=payload,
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
            {
                "base_info": {"channel_version": "agy-standalone"},
                "get_updates_buf": sync_buf,
            },
            timeout=self.long_poll_timeout + 15,
        )

    async def send_text(self, user_id: str, text: str, context_token: str) -> bool:
        if not text:
            return False
        if not context_token:
            LOG.warning("no context_token for %s; cannot send", user_id)
            return False
        data = await self.request(
            "ilink/bot/sendmessage",
            {
                "base_info": {"channel_version": "agy-standalone"},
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

    async def download_media(self, media: dict[str, Any], *, dest_name: str) -> Path | None:
        url = ""
        for key in ("cdn_url", "url", "download_url", "file_url"):
            url = str(media.get(key, "")).strip()
            if url:
                break
        if not url and self.cdn_base_url:
            file_id = str(media.get("file_id") or media.get("cdn_file_id") or "").strip()
            if file_id:
                url = f"{self.cdn_base_url}/{file_id.lstrip('/')}"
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
        aes_key_b64 = str(media.get("aes_key", "")).strip()
        if aes_key_b64:
            try:
                key = base64.b64decode(aes_key_b64)
                iv_b64 = str(media.get("iv", "")).strip()
                iv = base64.b64decode(iv_b64) if iv_b64 else bytes(16)
                blob = aes_cbc_decrypt(blob, key, iv)
            except Exception as exc:  # noqa: BLE001
                LOG.warning("CDN AES decrypt failed (%s); saving raw payload", exc)
        MEDIA_DIR.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", dest_name)[:80] or f"media_{int(time.time())}"
        dest = MEDIA_DIR / f"{int(time.time())}_{uuid.uuid4().hex[:6]}_{safe_name}"
        dest.write_bytes(blob)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        LOG.info("media saved: %s (%d bytes)", dest, len(blob))
        return dest

    # -- outbound media -----------------------------------------------------

    async def send_image(self, user_id: str, image_path: str | Path, context_token: str) -> bool:
        if not context_token:
            LOG.warning("no context_token for %s; cannot send image", user_id)
            return False
        try:
            path = Path(image_path)
            raw = path.read_bytes()
            key = os.urandom(16)
            iv = os.urandom(16)
            blob = aes_cbc_encrypt(raw, key, iv)
            md5 = hashlib.md5(raw).hexdigest()
            data = await self.request(
                "ilink/bot/getuploadurl",
                {
                    "base_info": {"channel_version": "agy-standalone"},
                    "context_token": context_token,
                    "ilink_user_id": user_id,
                    "file_size": len(blob),
                    "file_type": 1,
                    "file_md5": md5,
                },
            )
            if int(data.get("ret") or 0) != 0 or int(data.get("errcode") or 0) != 0:
                LOG.warning(
                    "getuploadurl failed ret=%s errmsg=%s",
                    data.get("ret"),
                    str(data.get("errmsg", ""))[:120],
                )
                return False
            upload_url = str(data.get("upload_url") or data.get("url") or "").strip()
            download_url = str(
                data.get("download_url") or data.get("url") or data.get("file_id") or ""
            ).strip()
            if not upload_url or not download_url:
                LOG.warning("getuploadurl missing upload/download url")
                return False
            sess = await self.session()
            async with sess.put(
                upload_url,
                data=blob,
                headers=self.cdn_headers(),
                timeout=aiohttp.ClientTimeout(total=120),
            ) as resp:
                if resp.status >= 400:
                    LOG.warning("CDN upload HTTP %s", resp.status)
                    return False
            await self.request(
                "ilink/bot/sendmessage",
                {
                    "base_info": {"channel_version": "agy-standalone"},
                    "msg": {
                        "from_user_id": "",
                        "to_user_id": user_id,
                        "client_id": uuid.uuid4().hex,
                        "message_type": 2,
                        "message_state": 2,
                        "context_token": context_token,
                        "item_list": [
                            {
                                "type": 2,
                                "image_item": {
                                    "url": download_url,
                                    "aes_key": base64.b64encode(key).decode("utf-8"),
                                    "iv": base64.b64encode(iv).decode("utf-8"),
                                    "file_size": len(raw),
                                    "file_md5": md5,
                                },
                            }
                        ],
                    },
                },
            )
            LOG.info("image sent to %s from %s", user_id, path.name)
            return True
        except Exception as exc:  # noqa: BLE001
            LOG.warning("send_image failed (%s); fallback to text", exc)
            return False

    async def get_typing_ticket(self, user_id: str, context_token: str) -> str:
        cached = self._typing_tickets.get(user_id)
        if cached and cached[1] > time.monotonic() and cached[0]:
            return cached[0]
        data = await self.request(
            "ilink/bot/getconfig",
            {
                "ilink_user_id": user_id,
                "context_token": context_token,
                "base_info": {"channel_version": "agy-standalone"},
            },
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
                "base_info": {"channel_version": "agy-standalone"},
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


def agy_env(cfg: dict[str, Any]) -> dict[str, str]:
    env = os.environ.copy()
    proxy = str(cfg.get("proxy", "http://127.0.0.1:10828"))
    no_proxy = str(cfg.get("no_proxy", ""))
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        env[key] = proxy
    for key in ("http_proxy", "https_proxy", "all_proxy"):
        env[key] = proxy
    env["NO_PROXY"] = no_proxy
    env["no_proxy"] = no_proxy
    env["HOME"] = "/root"
    env["PATH"] = "/root/.local/bin:" + env.get("PATH", "/usr/local/bin:/usr/bin:/bin")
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
        self.agy_bin = str(cfg.get("agy_bin", "/root/.local/bin/agy"))
        self.agy_cwd = str(cfg.get("agy_cwd", "/root"))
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
            env=agy_env(self.cfg),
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
        token = self.state.context_tokens.get(user_id, "")
        if await self.client.send_image(user_id, image_path, token):
            self.state.record_outbound(user_id)
            if caption.strip():
                await self.reply(user_id, caption)
            return True
        await self.reply(user_id, caption.strip() or f"[图片发送失败: {image_path}]")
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
            env=agy_env(self.cfg),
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
            env=agy_env(self.cfg),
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

        texts: list[str] = []
        media_paths: list[str] = []
        for item in msg.get("item_list", []) or []:
            if not isinstance(item, dict):
                continue
            itype = int(item.get("type") or 0)
            if itype == 1:
                texts.append(str(item.get("text_item", {}).get("text", "")))
            elif item.get("voice_item", {}).get("text"):
                texts.append(str(item["voice_item"]["text"]))
            elif itype == 2 and isinstance(item.get("image_item"), dict):
                media = dict(item["image_item"])
                dest = await self.client.download_media(media, dest_name=f"image_{user_id[:8]}.jpg")
                if dest:
                    media_paths.append(str(dest))
            elif isinstance(item.get("file_item"), dict):
                media = dict(item["file_item"])
                name = str(media.get("file_name") or media.get("name") or f"file_{user_id[:8]}.bin")
                dest = await self.client.download_media(media, dest_name=name)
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
        if stripped.startswith("/"):
            parts = re.split(r"\s+", stripped, maxsplit=1)
            cmd = parts[0].lower()
            arg = parts[1].strip() if len(parts) > 1 else ""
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
            new_buf = str(data.get("get_updates_buf") or "").strip()
            if new_buf:
                self.state.sync_buf = new_buf
            msgs = data.get("msgs")
            if isinstance(msgs, list):
                for msg in msgs:
                    if self._stop.is_set():
                        break
                    if isinstance(msg, dict):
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
        try:
            await self.start_callback_server()
        except Exception as exc:  # noqa: BLE001
            LOG.error("callback server failed to start (WeChat still works): %s", exc)
        try:
            await self.poll_loop()
        finally:
            self._stop.set()
            for task in list(self._workers.values()):
                task.cancel()
            if self._workers:
                await asyncio.gather(*self._workers.values(), return_exceptions=True)
            await self.stop_callback_server()
            await self.client.close()
            self.state.save()
            LOG.info("agy-wechat stopped")


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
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
