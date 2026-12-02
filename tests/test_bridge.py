"""Self-contained tests for the agy-wechat bridge queue + callback server.

WeChat send (Bridge.reply), the agy subprocess (Bridge.run_agy) and the typing
session are mocked, so no network or real agy/WeChat call is made.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Make the repository root importable.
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


def _text_msg(user: str, text: str) -> dict:
    return {
        "from_user_id": user,
        "context_token": "ctx-token",
        "item_list": [{"type": 1, "text_item": {"text": text}}],
    }


class BridgeQueueAndCallbackTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._old_state_path = B.STATE_PATH
        self._old_typing = B.TypingSession
        self._old_token_env = os.environ.get("AGY_CALLBACK_TOKEN_FILE")
        B.STATE_PATH = self.tmp / "state.json"
        B.TypingSession = _DummyTyping
        os.environ["AGY_CALLBACK_TOKEN_FILE"] = str(self.tmp / "callback.token")
        cfg = {
            "token": "test-token",
            "base_url": "http://127.0.0.1:1",
            "whitelist": ["u1"],
            "agy_bin": "/bin/false",
            "agy_cwd": str(self.tmp),
            "proxy": "",
        }
        self.b = B.Bridge(cfg)
        self.replies: list[tuple[str, str]] = []
        self.callback_jobs: list[dict] = []

        async def fake_reply(user_id: str, text: str) -> None:
            self.replies.append((user_id, text))

        self.b.reply = fake_reply  # type: ignore[assignment]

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

    async def _wait_for(self, predicate, timeout: float = 3.0) -> None:
        deadline = asyncio.get_running_loop().time() + timeout
        while not predicate():
            if asyncio.get_running_loop().time() > deadline:
                self.fail("timed out waiting for condition")
            await asyncio.sleep(0.01)

    async def test_serial_queue_prevents_overlap(self) -> None:
        self.b.state.context_tokens["u1"] = "ctx-token"
        active = 0
        peak = 0
        calls: list[str] = []

        async def fake_run_agy(prompt, conversation_id, timeout=None):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            calls.append(prompt)
            await asyncio.sleep(0.06)
            active -= 1
            return {"status": "OK", "response": "ok", "conversation_id": "c1"}

        self.b.run_agy = fake_run_agy  # type: ignore[assignment]
        await self.b.enqueue_message(_text_msg("u1", "first"))
        await self.b.enqueue_message(_text_msg("u1", "second"))
        await self._wait_for(lambda: len(calls) == 2 and len(self.replies) == 2)

        self.assertEqual(peak, 1, "two agy runs overlapped for the same chat")
        self.assertEqual(calls, ["first", "second"])
        self.assertEqual(len(self.replies), 2)

    async def test_callback_auth_rejects_bad_token(self) -> None:
        async def fake_handle_callback(job: dict) -> None:
            self.callback_jobs.append(job)

        self.b._handle_callback_job = fake_handle_callback  # type: ignore[assignment]
        self.b._callback_token = "secret-token"
        port = await self.b.start_callback_server(port=0)
        url = f"http://127.0.0.1:{port}/internal/job-done"
        payload = {
            "job_id": "job-auth",
            "exit_code": 0,
            "elapsed": 1.2,
            "log_path": "/tmp/x.log",
            "summary": "done",
        }
        async with aiohttp.ClientSession() as session:
            missing = await session.post(url, json=payload)
            wrong = await session.post(
                url, json=payload, headers={"X-Callback-Token": "nope"}
            )
            good = await session.post(
                url, json=payload, headers={"X-Callback-Token": "secret-token"}
            )
            self.assertEqual(missing.status, 401)
            self.assertEqual(wrong.status, 401)
            self.assertEqual(good.status, 202)
            body = await good.json()
            self.assertTrue(body["ok"])
        await self._wait_for(lambda: len(self.callback_jobs) == 1)
        self.assertEqual(self.callback_jobs[0]["job_id"], "job-auth")

        health = f"http://127.0.0.1:{port}/healthz"
        async with aiohttp.ClientSession() as session:
            resp = await session.get(health)
            self.assertEqual(resp.status, 200)
            self.assertTrue((await resp.json())["ok"])

    async def test_callback_wakes_agy_success(self) -> None:
        self.b.state.last_active_chat = "u1"
        self.b.state.context_tokens["u1"] = "ctx-token"
        seen: list[str] = []

        async def fake_run_agy(prompt, conversation_id, timeout=None):
            seen.append(prompt)
            return {"status": "OK", "response": "任务已完成，结果正常。", "conversation_id": "c1"}

        self.b.run_agy = fake_run_agy  # type: ignore[assignment]
        job = self.b._normalize_callback_payload(
            {"job_id": "job-ok", "exit_code": 0, "elapsed": 3, "summary": "all good"}
        )
        await self.b._handle_callback_job(job)

        self.assertEqual(len(self.replies), 1)
        self.assertEqual(self.replies[0], ("u1", "任务已完成，结果正常。"))
        self.assertIn("job-ok", seen[0])

    async def test_callback_falls_back_when_agy_fails(self) -> None:
        self.b.state.last_active_chat = "u1"
        self.b.state.context_tokens["u1"] = "ctx-token"

        async def failing_run_agy(prompt, conversation_id, timeout=None):
            return {"status": "ERROR", "response": "agy 执行失败。"}

        self.b.run_agy = failing_run_agy  # type: ignore[assignment]
        job = self.b._normalize_callback_payload(
            {
                "job_id": "job-fail",
                "exit_code": 2,
                "elapsed": 9,
                "log_path": "/tmp/job.log",
                "summary": "Traceback: boom",
            }
        )
        await self.b._handle_callback_job(job)

        self.assertEqual(len(self.replies), 1)
        user, text = self.replies[0]
        self.assertEqual(user, "u1")
        self.assertIn("后台任务完成", text)
        self.assertIn("job-fail", text)
        self.assertIn("失败", text)

    async def test_callback_falls_back_on_agy_timeout(self) -> None:
        self.b.state.last_active_chat = "u1"
        self.b.state.context_tokens["u1"] = "ctx-token"

        async def timeout_run_agy(prompt, conversation_id, timeout=None):
            raise asyncio.TimeoutError

        self.b.run_agy = timeout_run_agy  # type: ignore[assignment]
        job = self.b._normalize_callback_payload(
            {"job_id": "job-timeout", "exit_code": 0, "elapsed": 5, "summary": "x"}
        )
        await self.b._handle_callback_job(job)

        self.assertEqual(len(self.replies), 1)
        self.assertIn("job-timeout", self.replies[0][1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
