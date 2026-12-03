"""Tests for the silent idle auto-compact guards.

No network, no real agy process: Bridge.run_agy, Bridge.reply and
TypingSession are mocked; the transcript is a temporary local file.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from logging.handlers import RotatingFileHandler
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import aiohttp  # noqa: E402

import bridge as B  # noqa: E402


class _DummyTyping:
    def __init__(self, *_args, **_kwargs) -> None:
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_exc) -> bool:
        return False


class AutoCompactTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._old_state_path = B.STATE_PATH
        self._old_typing = B.TypingSession
        self._old_token_env = os.environ.get("AGY_CALLBACK_TOKEN_FILE")
        B.STATE_PATH = self.tmp / "state.json"
        B.TypingSession = _DummyTyping
        os.environ["AGY_CALLBACK_TOKEN_FILE"] = str(self.tmp / "callback.token")
        self.transcript = self.tmp / "transcript.jsonl"
        self.transcript.write_bytes(b"x" * 16)
        self.audit_path = self.tmp / "audit.log"
        cfg = {
            "token": "test-token",
            "base_url": "http://127.0.0.1:1",
            "whitelist": ["u1"],
            "agy_bin": "/bin/false",
            "agy_cwd": str(self.tmp),
            "proxy": "",
            "auto_compact_transcript": str(self.transcript),
            "auto_compact_log_file": str(self.audit_path),
            "auto_compact_enabled": True,
            "auto_compact_turns": 3,
            "auto_compact_kb": 1,
            "auto_compact_idle_sec": 60,
            "auto_compact_cooldown_sec": 1800,
            "auto_compact_max_failures": 2,
        }
        self.b = B.Bridge(cfg)
        self.b.state.conversation_id = "conv-1"
        self.b.state.save()
        self.replies: list[tuple[str, str]] = []
        self.compact_calls: list[tuple[str, str | None]] = []

        async def fake_reply(user_id: str, text: str) -> None:
            self.replies.append((user_id, text))

        async def fake_run_agy(prompt, conversation_id, timeout=None):
            self.compact_calls.append((prompt, conversation_id))
            return {
                "status": "OK",
                "response": "compacted",
                "conversation_id": conversation_id,
            }

        self.b.reply = fake_reply  # type: ignore[assignment]
        self.b.run_agy = fake_run_agy  # type: ignore[assignment]
        self._st()  # create record, baseline = current transcript size

    async def asyncTearDown(self) -> None:
        await self.b.stop_callback_server()
        self.b._stop.set()
        for task in list(self.b._workers.values()):
            task.cancel()
        if self.b._workers:
            await asyncio.gather(*self.b._workers.values(), return_exceptions=True)
        await self.b.client.close()
        B.STATE_PATH = self._old_state_path
        B.TypingSession = self._old_typing
        if self._old_token_env is None:
            os.environ.pop("AGY_CALLBACK_TOKEN_FILE", None)
        else:
            os.environ["AGY_CALLBACK_TOKEN_FILE"] = self._old_token_env
        self._tmp.cleanup()

    def _st(self, **updates):
        st = self.b._get_ac_state()
        if updates:
            st.update(updates)
            self.b.state.save()
        return st

    def _idle(self, now: float) -> None:
        self._st(last_activity_ts=now - 120.0)

    async def test_turn_threshold_triggers(self) -> None:
        now = 10_000.0
        self._idle(now)
        self._st(turns_since_compact=3, last_compact_ts=0.0)
        result = await self.b._auto_compact_tick(now=now)
        self.assertTrue(result["triggered"])
        self.assertTrue(result["ok"])
        self.assertEqual(self.compact_calls, [("/compact", "conv-1")])
        st = self._st()
        self.assertEqual(st["turns_since_compact"], 0)
        self.assertEqual(st["consecutive_compact_failures"], 0)
        self.assertEqual(st["last_compact_ts"], now)
        self.assertEqual(
            st["last_compact_transcript_bytes"], self.transcript.stat().st_size
        )

    async def test_delta_threshold_and_no_reloop(self) -> None:
        now = 20_000.0
        self.b.acfg["idle_sec"] = 0
        self.b.acfg["cooldown_sec"] = 0
        self._st(turns_since_compact=0, last_activity_ts=now - 1.0)
        with self.transcript.open("ab") as fh:
            fh.write(b"y" * 4096)
        first = await self.b._auto_compact_tick(now=now)
        self.assertTrue(first["triggered"])
        self.assertTrue(first["ok"])
        self.assertEqual(len(self.compact_calls), 1)
        baseline = self._st()["last_compact_transcript_bytes"]
        self.assertEqual(baseline, self.transcript.stat().st_size)

        second = await self.b._auto_compact_tick(now=now + 1.0)
        self.assertFalse(second["triggered"])
        self.assertEqual(second["reason"], "below_threshold")
        self.assertEqual(len(self.compact_calls), 1)
        summary = self.b._ac_summary()
        self.assertEqual(summary["delta_bytes"], 0)

    async def test_idle_gate_blocks_trigger(self) -> None:
        now = 30_000.0
        self._st(turns_since_compact=99, last_activity_ts=now - 5.0)
        result = await self.b._auto_compact_tick(now=now)
        self.assertFalse(result["triggered"])
        self.assertEqual(result["reason"], "active")
        self.assertEqual(self.compact_calls, [])

    async def test_cooldown_gate_blocks_trigger(self) -> None:
        now = 40_000.0
        self._idle(now)
        self._st(turns_since_compact=99, last_compact_ts=now - 10.0)
        result = await self.b._auto_compact_tick(now=now)
        self.assertFalse(result["triggered"])
        self.assertEqual(result["reason"], "cooldown")
        self.assertEqual(self.compact_calls, [])

    async def test_failure_circuit_breaker_pauses(self) -> None:
        now = 50_000.0
        self.b.acfg["cooldown_sec"] = 0
        self._idle(now)
        self._st(turns_since_compact=3, last_compact_ts=0.0)

        async def failing_run_agy(prompt, conversation_id, timeout=None):
            self.compact_calls.append((prompt, conversation_id))
            return {"status": "ERROR", "response": ""}

        self.b.run_agy = failing_run_agy  # type: ignore[assignment]
        first = await self.b._auto_compact_tick(now=now)
        self.assertTrue(first["triggered"])
        self.assertFalse(first["ok"])
        self.assertFalse(self._st()["auto_compact_paused"])
        second = await self.b._auto_compact_tick(now=now + 1.0)
        self.assertTrue(second["triggered"])
        self.assertTrue(second["paused"])
        self.assertTrue(self._st()["auto_compact_paused"])
        third = await self.b._auto_compact_tick(now=now + 2.0)
        self.assertFalse(third["triggered"])
        self.assertEqual(third["reason"], "paused")
        self.assertEqual(len(self.compact_calls), 2)

    async def test_manual_compact_resets(self) -> None:
        self._st(
            turns_since_compact=99,
            consecutive_compact_failures=2,
            auto_compact_paused=True,
            last_compact_transcript_bytes=1,
        )
        passed = await self.b.dispatch_command("u1", "/compact", "")
        self.assertFalse(passed)  # still passes through to agy
        st = self._st()
        self.assertEqual(st["turns_since_compact"], 0)
        self.assertEqual(st["consecutive_compact_failures"], 0)
        self.assertFalse(st["auto_compact_paused"])
        self.assertEqual(
            st["last_compact_transcript_bytes"], self.transcript.stat().st_size
        )
        self.assertGreater(st["last_compact_ts"], 0)

    async def test_manual_new_resets(self) -> None:
        self._st(
            turns_since_compact=99,
            consecutive_compact_failures=2,
            auto_compact_paused=True,
        )
        handled = await self.b.dispatch_command("u1", "/new", "")
        self.assertTrue(handled)
        self.assertIsNone(self.b.state.conversation_id)
        pending = self.b.state.auto_compact[B.AUTO_COMPACT_PENDING_KEY]
        self.assertEqual(pending["turns_since_compact"], 0)
        self.assertEqual(pending["consecutive_compact_failures"], 0)
        self.assertFalse(pending["auto_compact_paused"])

    def _audit_text(self) -> str:
        if not self.audit_path.exists():
            return ""
        return self.audit_path.read_text(encoding="utf-8")

    def test_rotating_handler_created(self) -> None:
        handlers = [
            h
            for h in self.b.audit_log.handlers
            if isinstance(h, RotatingFileHandler)
        ]
        self.assertTrue(handlers)
        handler = handlers[0]
        self.assertEqual(handler.maxBytes, 1_000_000)
        self.assertEqual(handler.backupCount, 3)
        self.assertTrue(self.audit_path.exists())

    async def test_auto_audit_start_and_done(self) -> None:
        now = 60_000.0
        self._idle(now)
        self._st(turns_since_compact=3, last_compact_ts=0.0)
        result = await self.b._auto_compact_tick(now=now)
        self.assertTrue(result["ok"])
        text = self._audit_text()
        self.assertIn(
            "event=auto_compact_start trigger=auto conv=conv-1 reason=turns",
            text,
        )
        done = [ln for ln in text.splitlines() if "event=auto_compact_done" in ln]
        self.assertEqual(len(done), 1)
        self.assertIn("trigger=auto conv=conv-1", done[0])
        self.assertIn("elapsed_s=", done[0])
        self.assertIn("before_bytes=16", done[0])
        self.assertIn("after_bytes=16", done[0])
        self.assertIn("saved_bytes=0", done[0])

    async def test_auto_audit_failed(self) -> None:
        now = 61_000.0
        self.b.acfg["cooldown_sec"] = 0
        self._idle(now)
        self._st(turns_since_compact=3, last_compact_ts=0.0)

        async def failing_run_agy(prompt, conversation_id, timeout=None):
            return {"status": "ERROR", "response": "", "error": "boom detail"}

        self.b.run_agy = failing_run_agy  # type: ignore[assignment]
        result = await self.b._auto_compact_tick(now=now)
        self.assertFalse(result["ok"])
        failed = [
            ln
            for ln in self._audit_text().splitlines()
            if "event=auto_compact_failed" in ln
        ]
        self.assertEqual(len(failed), 1)
        self.assertIn("trigger=auto conv=conv-1", failed[0])
        self.assertIn("elapsed_s=", failed[0])
        self.assertIn("failures=1/2", failed[0])
        self.assertIn("paused=False", failed[0])
        self.assertIn("err=boom detail", failed[0])

    async def test_manual_audit_reset(self) -> None:
        self._st(turns_since_compact=9, last_compact_transcript_bytes=1)
        passed = await self.b.dispatch_command("u1", "/compact", "")
        self.assertFalse(passed)
        lines = [
            ln
            for ln in self._audit_text().splitlines()
            if "event=manual_compact_reset" in ln
        ]
        self.assertEqual(len(lines), 1)
        self.assertIn("trigger=manual conv=conv-1", lines[0])
        self.assertIn("turns=9", lines[0])
        self.assertIn("delta_bytes=15", lines[0])

    async def test_audit_conv_id_truncated(self) -> None:
        long_id = "12345678-aaaa-bbbb-cccc-dddddddddddd"
        self.b.state.conversation_id = long_id
        self.b.state.save()
        now = 62_000.0
        self.b.acfg["idle_sec"] = 0
        self.b.acfg["cooldown_sec"] = 0
        self._st(
            turns_since_compact=3,
            last_compact_ts=0.0,
            last_activity_ts=now - 120.0,
        )
        await self.b._auto_compact_tick(now=now)
        text = self._audit_text()
        self.assertNotIn(long_id, text)
        self.assertIn("conv=12345678", text)

    async def test_healthz_exposes_auto_compact(self) -> None:
        port = await self.b.start_callback_server(port=0)
        async with aiohttp.ClientSession() as session:
            resp = await session.get(f"http://127.0.0.1:{port}/healthz")
            self.assertEqual(resp.status, 200)
            body = await resp.json()
        self.assertIn("auto_compact", body)
        self.assertTrue(body["auto_compact"]["enabled"])
        self.assertEqual(
            body["auto_compact"]["turns_threshold"], self.b.acfg["turns"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
