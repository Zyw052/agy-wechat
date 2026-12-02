"""Protocol-compliance tests for the openclaw-weixin alignment.

No external network is used: every HTTP interaction is against a loopback
aiohttp mock server. agy is never launched.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import aiohttp  # noqa: E402
from aiohttp import web  # noqa: E402

import bridge as B  # noqa: E402


class ProtocolHelperTests(unittest.TestCase):
    def test_client_version_encoding_and_semver(self) -> None:
        self.assertEqual(B.normalize_channel_version("v3.0.1-rc.1"), "3.0.1")
        self.assertEqual(B.normalize_channel_version("garbage"), B.DEFAULT_CHANNEL_VERSION)
        self.assertEqual(B.encode_client_version("3.0.1"), 0x00030001)
        self.assertEqual(B.encode_client_version_header("3.0.1"), "196609")
        self.assertEqual(B.encode_client_version("1.0.11"), 65547)

    def test_headers_and_base_info(self) -> None:
        client = B.ILinkClient(
            {
                "token": "tok",
                "base_url": "http://127.0.0.1:1",
                "channel_version": "3.0.1",
                "sk_route_tag": "10086",
            }
        )
        headers = client.headers()
        self.assertEqual(headers["iLink-App-Id"], "bot")
        self.assertEqual(headers["iLink-App-ClientVersion"], "196609")
        self.assertEqual(headers["SKRouteTag"], "10086")
        self.assertEqual(headers["Authorization"], "Bearer tok")
        self.assertIn("X-WECHAT-UIN", headers)
        app_headers = client.app_headers()
        self.assertNotIn("Authorization", app_headers)
        self.assertNotIn("X-WECHAT-UIN", app_headers)
        self.assertEqual(client.base_info()["channel_version"], "3.0.1")
        self.assertEqual(
            B.append_route_tag("https://ilinkai.weixin.qq.com/x?a=1", "10086"),
            "https://ilinkai.weixin.qq.com/x?a=1&_cradle_hostname=g10086",
        )

    def test_media_crypto(self) -> None:
        key = bytes(range(16))
        plain = b"hello weixin media" * 7
        cipher = B.aes_ecb_encrypt(plain, key)
        self.assertEqual(len(cipher), B.aes_ecb_padded_size(len(plain)))
        self.assertEqual(B.aes_ecb_decrypt(cipher, key), plain)
        self.assertEqual(B.decode_media_key(key.hex()), key)
        self.assertEqual(B.decode_media_key(base64.b64encode(key).decode()), key)
        self.assertEqual(
            B.decode_media_key(base64.b64encode(key.hex().encode()).decode()), key
        )

    def test_config_env_fallback(self) -> None:
        env = {
            "AGY_BIN": "/opt/agy/bin/agy",
            "AGY_CWD": "/srv/work",
            "AGY_PROXY": "http://proxy.example:3128",
            "HOME": "/home/tester",
            "AGY_WECHAT_MEDIA_DIR": "/var/tmp/media",
            "PATH": "/usr/bin:/bin",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(B.resolve_agy_bin({}), "/opt/agy/bin/agy")
            self.assertEqual(B.resolve_agy_cwd({}), "/srv/work")
            self.assertEqual(B.resolve_proxy({}), "http://proxy.example:3128")
            self.assertEqual(B.resolve_media_dir({}), Path("/var/tmp/media"))
            resolved = B.agy_env({}, "/opt/agy/bin/agy")
            self.assertEqual(resolved["HOME"], "/home/tester")
            self.assertTrue(resolved["PATH"].startswith("/opt/agy/bin"))
            self.assertEqual(resolved["HTTP_PROXY"], "http://proxy.example:3128")
        # Explicit config still wins (live-config backward compatibility).
        self.assertEqual(B.resolve_agy_bin({"agy_bin": "/custom/agy"}), "/custom/agy")
        self.assertEqual(B.resolve_agy_cwd({"agy_cwd": "/custom"}), "/custom")
        self.assertEqual(B.resolve_proxy({"proxy": "http://p:1"}), "http://p:1")


class AesEcbMediaTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.uploads: list[tuple[dict, bytes, dict]] = []
        self.sent: list[dict] = []
        self.downloads: list[bytes] = []
        self.upload_cipher: bytes = b""
        self.param_only = False

        async def get_upload_url(request: web.Request) -> web.Response:
            body = await request.json()
            self.uploads.append((body, b"", dict(request.headers)))
            port = self.port
            payload = {"upload_param": "UPARAM"}
            if not self.param_only:
                payload["upload_full_url"] = f"http://127.0.0.1:{port}/upload"
            return web.json_response(payload)

        async def upload(request: web.Request) -> web.Response:
            body = await request.read()
            self.upload_cipher = body
            return web.Response(
                status=200, headers={"x-encrypted-param": "DOWNLOAD-PARAM"}
            )

        async def send_message(request: web.Request) -> web.Response:
            self.sent.append(await request.json())
            return web.json_response({"ret": 0})

        async def cdn_download(request: web.Request) -> web.Response:
            return web.Response(body=self.downloads.pop(0), status=200)

        app = web.Application()
        app.router.add_post("/ilink/bot/getuploadurl", get_upload_url)
        app.router.add_post("/upload", upload)
        app.router.add_post("/cdn/upload", upload)
        app.router.add_post("/ilink/bot/sendmessage", send_message)
        app.router.add_get("/cdn/download", cdn_download)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.client = B.ILinkClient(
            {
                "token": "tok",
                "base_url": f"http://127.0.0.1:{self.port}",
                "cdn_base_url": f"http://127.0.0.1:{self.port}/cdn",
                "channel_version": "3.0.1",
            }
        )
        self.client.media_dir = self.tmp_path / "media"

    async def asyncTearDown(self) -> None:
        await self.client.close()
        await self.runner.cleanup()
        self.tmp.cleanup()

    async def test_getuploadurl_contract_and_upload(self) -> None:
        raw = b"PNGDATA" * 13
        path = self.tmp_path / "photo.png"
        path.write_bytes(raw)
        ok = await self.client.send_media("u1", path, "ctx", media_type=1)
        self.assertTrue(ok)

        body, _, headers = self.uploads[0]
        self.assertEqual(
            set(body),
            {
                "filekey",
                "media_type",
                "to_user_id",
                "rawsize",
                "rawfilemd5",
                "filesize",
                "no_need_thumb",
                "aeskey",
                "base_info",
            },
        )
        self.assertEqual(len(body["filekey"]), 32)
        self.assertEqual(body["media_type"], 1)
        self.assertEqual(body["to_user_id"], "u1")
        self.assertEqual(body["rawsize"], len(raw))
        self.assertEqual(body["rawfilemd5"], hashlib.md5(raw).hexdigest())
        self.assertEqual(body["filesize"], B.aes_ecb_padded_size(len(raw)))
        self.assertTrue(body["no_need_thumb"])
        self.assertRegex(body["aeskey"], r"^[0-9a-f]{32}$")
        self.assertEqual(body["base_info"]["channel_version"], "3.0.1")
        self.assertEqual(headers["iLink-App-ClientVersion"], "196609")

        key = bytes.fromhex(body["aeskey"])
        self.assertEqual(B.aes_ecb_decrypt(self.upload_cipher, key), raw)

        sent = self.sent[0]["msg"]["item_list"][0]
        self.assertEqual(sent["type"], 2)
        media = sent["image_item"]["media"]
        self.assertEqual(media["encrypt_query_param"], "DOWNLOAD-PARAM")
        self.assertEqual(
            media["aes_key"],
            base64.b64encode(body["aeskey"].encode()).decode(),
        )
        self.assertEqual(media["encrypt_type"], 1)
        self.assertEqual(sent["image_item"]["mid_size"], body["filesize"])
        self.assertNotIn("file_size", sent["image_item"])
        self.assertNotIn("file_type", body)
        self.assertNotIn("file_md5", body)

    async def test_upload_param_fallback(self) -> None:
        self.param_only = True
        path = self.tmp_path / "doc.bin"
        path.write_bytes(b"fallback-url-test" * 5)
        ok = await self.client.send_media("u1", path, "ctx", media_type=3)
        self.assertTrue(ok)
        self.assertTrue(self.upload_cipher)
        item = self.sent[0]["msg"]["item_list"][0]
        self.assertEqual(item["type"], 4)
        self.assertEqual(item["file_item"]["file_name"], "doc.bin")
        self.assertEqual(item["file_item"]["media"]["encrypt_query_param"], "DOWNLOAD-PARAM")

    async def test_inbound_media_ecb_decrypt(self) -> None:
        key = bytes(range(16))
        plain = b"inbound-file-content"
        cipher = B.aes_ecb_encrypt(plain, key)
        self.downloads.append(cipher)
        media = {
            "image_item": {
                "aeskey": key.hex(),
                "media": {"encrypt_query_param": "QP"},
            }
        }
        dest = await self.client.download_media(
            media["image_item"], dest_name="in.jpg"
        )
        self.assertIsNotNone(dest)
        self.assertEqual(Path(dest).read_bytes(), plain)
        self.assertEqual(Path(dest).parent, self.client.media_dir)


class QrLoginTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.qr_requests: list[tuple[dict, dict]] = []
        self.status_requests: list[dict] = []
        self.statuses: list[dict] = []
        self.qr_count = 0

        async def get_qr(request: web.Request) -> web.Response:
            self.qr_count += 1
            self.qr_requests.append(
                (await request.json(), dict(request.headers))
            )
            return web.json_response(
                {
                    "qrcode": f"Q{self.qr_count}",
                    "qrcode_img_content": f"https://example.test/qr?qrcode=Q{self.qr_count}",
                }
            )

        async def status(request: web.Request) -> web.Response:
            self.status_requests.append(
                {"query": dict(request.query), "headers": dict(request.headers)}
            )
            payload = self.statuses.pop(0) if self.statuses else {"status": "wait"}
            return web.json_response(payload)

        app = web.Application()
        app.router.add_post("/ilink/bot/get_bot_qrcode", get_qr)
        app.router.add_get("/ilink/bot/get_qrcode_status", status)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.config_path = self.tmp_path / "config.json"
        self.seed = {
            "token": "old-token",
            "base_url": "https://old.example",
            "whitelist": ["u1"],
            "agy_bin": "/bin/true",
            "agy_cwd": str(self.tmp_path),
        }
        self.config_path.write_text(json.dumps(self.seed), encoding="utf-8")
        self.output: list[str] = []

    async def asyncTearDown(self) -> None:
        await self.runner.cleanup()
        self.tmp.cleanup()

    async def _run(self, prompt=lambda _: "123456") -> int:
        async def no_sleep(_seconds: float) -> None:
            return None

        return await B.run_qr_login(
            config_path=self.config_path,
            base_url=self.base,
            cfg=dict(self.seed),
            prompt=prompt,
            output=self.output.append,
            render=False,
            sleep_func=no_sleep,
            timeout_s=10,
        )

    async def test_login_flow_pin_and_persist(self) -> None:
        self.statuses = [
            {"status": "wait"},
            {"status": "scaned"},
            {"status": "need_verifycode"},
            {"status": "confirmed", "data": {
                "bot_token": "new-token",
                "ilink_bot_id": "bot@im.bot",
                "baseurl": self.base,
                "ilink_user_id": "scanner-user",
            }},
        ]
        rc = await self._run()
        self.assertEqual(rc, 0)
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["token"], "new-token")
        self.assertEqual(saved["bot_token"], "new-token")
        self.assertEqual(saved["account_id"], "bot@im.bot")
        self.assertEqual(saved["ilink_bot_id"], "bot@im.bot")
        self.assertEqual(saved["ilink_user_id"], "scanner-user")
        self.assertEqual(saved["base_url"], self.base)
        self.assertEqual(saved["whitelist"], ["u1"])  # preserved live setting

        body, headers = self.qr_requests[0]
        self.assertEqual(body["local_token_list"], ["old-token"])
        self.assertEqual(headers["iLink-App-ClientVersion"], "196609")
        self.assertEqual(headers["iLink-App-Id"], "bot")
        self.assertIn("X-WECHAT-UIN", headers)
        self.assertNotIn("Authorization", headers)

        self.assertNotIn("verify_code", self.status_requests[0]["query"])
        self.assertEqual(self.status_requests[-1]["query"]["verify_code"], "123456")
        self.assertEqual(
            self.status_requests[0]["headers"]["iLink-App-ClientVersion"], "196609"
        )
        self.assertNotIn("Authorization", self.status_requests[0]["headers"])

    async def test_expired_refreshes_qr(self) -> None:
        self.statuses = [
            {"status": "expired"},
            {"status": "confirmed", "bot_token": "t2", "ilink_bot_id": "b2",
             "baseurl": self.base, "ilink_user_id": "u2"},
        ]
        rc = await self._run()
        self.assertEqual(rc, 0)
        self.assertEqual(self.qr_count, 2)

    async def test_redirect_then_confirm(self) -> None:
        self.statuses = [
            {"status": "scaned_but_redirect", "redirect_host": self.base},
            {"status": "confirmed", "bot_token": "t3", "ilink_bot_id": "b3",
             "baseurl": self.base, "ilink_user_id": "u3"},
        ]
        rc = await self._run()
        self.assertEqual(rc, 0)
        self.assertEqual(len(self.status_requests), 2)

    async def test_binded_redirect_no_new_credentials(self) -> None:
        self.statuses = [{"status": "binded_redirect"}]
        rc = await self._run()
        self.assertEqual(rc, 0)
        saved = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["token"], "old-token")


class BackoffAndLongPollTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self._old_state = B.STATE_PATH
        self._old_token = os.environ.get("AGY_CALLBACK_TOKEN_FILE")
        B.STATE_PATH = self.tmp_path / "state.json"
        os.environ["AGY_CALLBACK_TOKEN_FILE"] = str(self.tmp_path / "cb.token")
        self.b = B.Bridge(
            {
                "token": "tok",
                "base_url": "http://127.0.0.1:1",
                "whitelist": ["u1"],
                "agy_bin": "/bin/true",
                "agy_cwd": str(self.tmp_path),
                "proxy": "",
            }
        )

    async def asyncTearDown(self) -> None:
        self.b._stop.set()
        await self.b.client.close()
        B.STATE_PATH = self._old_state
        if self._old_token is None:
            os.environ.pop("AGY_CALLBACK_TOKEN_FILE", None)
        else:
            os.environ["AGY_CALLBACK_TOKEN_FILE"] = self._old_token
        self.tmp.cleanup()

    async def test_14_backoff_is_one_hour(self) -> None:
        sleeps: list[float] = []

        async def fake_updates(_buf):
            return {"ret": 0, "errcode": -14}

        async def fake_sleep(seconds):
            sleeps.append(float(seconds))
            if seconds >= 3600:
                self.b._stop.set()

        self.b.client.get_updates = fake_updates  # type: ignore[assignment]
        with mock.patch.object(B.asyncio, "sleep", fake_sleep):
            await self.b.poll_loop()
        self.assertIn(3600.0, sleeps)
        self.assertEqual(B.SESSION_EXPIRED_BACKOFF, 3600.0)

    async def test_honors_server_longpoll_timeout(self) -> None:
        calls = 0

        async def fake_updates(_buf):
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"ret": 0, "msgs": [], "longpolling_timeout_ms": 5000}
            self.b._stop.set()
            return {"ret": 0, "msgs": []}

        self.b.client.get_updates = fake_updates  # type: ignore[assignment]
        await self.b.poll_loop()
        self.assertEqual(self.b.client.long_poll_timeout, 5.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
