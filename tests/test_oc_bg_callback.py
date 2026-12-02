"""Integration test for the locally installed oc-bg completion callback.

Uses a fake opencode binary and a loopback HTTP sink; no real OpenCode job and
no network beyond 127.0.0.1.
"""

from __future__ import annotations

import asyncio
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from aiohttp import web

OC_BG = pathlib.Path(
    os.environ.get("OC_BG_CLI")
    or shutil.which("oc-bg")
    or (pathlib.Path.home() / ".local" / "bin" / "oc-bg")
)


@unittest.skipUnless(OC_BG.is_file(), "oc-bg not installed")
class OcBgCallbackTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.got: list[dict] = []

        async def handler(request: web.Request) -> web.Response:
            self.got.append(await request.json())
            return web.json_response({"ok": True}, status=202)

        app = web.Application()
        app.router.add_post("/internal/job-done", handler)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        fake = self.tmp / "fake-open"
        fake.write_text(
            '#!/bin/sh\necho "hello"\nfor i in $(seq 1 30); do echo "line $i"; done\nexit 0\n',
            encoding="utf-8",
        )
        fake.chmod(0o755)
        token = self.tmp / "token"
        token.write_text("tok123\n", encoding="utf-8")
        token.chmod(0o600)
        self.env = dict(
            os.environ,
            OC_BG_BIN=str(fake),
            OC_BG_JOBS_ROOT=str(self.tmp / "jobs"),
            OC_BG_CALLBACK_URL=f"http://127.0.0.1:{port}/internal/job-done",
            OC_BG_CALLBACK_TOKEN_FILE=str(token),
        )

    async def asyncTearDown(self) -> None:
        await self._runner.cleanup()
        self._tmp.cleanup()

    async def _wait(self, predicate, timeout: float = 5.0) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while not predicate():
            if loop.time() > deadline:
                self.fail("timed out")
            await asyncio.sleep(0.02)

    def _start(self, job: str, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [str(OC_BG), "start", job, str(self.tmp), "x/y", *extra, "--", "run it"],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    async def test_callback_payload_and_no_callback_flag(self) -> None:
        res = self._start("smoke1")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("callback=1", res.stdout)
        await self._wait(lambda: len(self.got) >= 1)
        job = self.got[0]
        self.assertEqual(job["job_id"], "smoke1")
        self.assertEqual(job["exit_code"], 0)
        self.assertIn("line 30", job["summary"])
        self.assertEqual(len(job["summary"].splitlines()), 25)

        # Backward-compatible monitor commands.
        status = subprocess.run(
            [str(OC_BG), "status", "smoke1"], env=self.env, capture_output=True, text=True
        )
        self.assertIn("DONE", status.stdout)
        self.assertIn("exit_code=0", status.stdout)
        tail = subprocess.run(
            [str(OC_BG), "tail", "smoke1", "3"], env=self.env, capture_output=True, text=True
        )
        self.assertIn("line 30", tail.stdout)
        listing = subprocess.run(
            [str(OC_BG), "list"], env=self.env, capture_output=True, text=True
        )
        self.assertIn("smoke1", listing.stdout)

        before = len(self.got)
        res2 = self._start("smoke2", "--no-callback")
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertIn("callback=off", res2.stdout)
        await self._wait(
            lambda: "DONE"
            in subprocess.run(
                [str(OC_BG), "status", "smoke2"],
                env=self.env,
                capture_output=True,
                text=True,
            ).stdout
        )
        await asyncio.sleep(0.4)
        self.assertEqual(len(self.got), before, "--no-callback still posted")


if __name__ == "__main__":
    unittest.main(verbosity=2)
