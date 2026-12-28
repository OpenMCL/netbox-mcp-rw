import asyncio
import socket
import threading
import time
import unittest

import httpx
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from auth import BearerAuthMiddleware
from server import mcp

TOKEN = "test-token"


class BearerAuthTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        cls.url = f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        app = BearerAuthMiddleware(mcp.streamable_http_app(), TOKEN)
        cls.server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
        cls.thread = threading.Thread(target=cls.server.run, kwargs={"sockets": [sock]})
        cls.thread.start()
        deadline = time.monotonic() + 10
        while not cls.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("server did not start")
            time.sleep(0.05)

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(10)

    def test_rejects_missing_or_wrong_credentials(self):
        cases = {
            "missing": None,
            "wrong token": "Bearer nope",
            "token prefix": f"Bearer {TOKEN[:-1]}",
            "empty token": "Bearer",
            "wrong scheme": f"Basic {TOKEN}",
            "no scheme": TOKEN,
            "non-ascii": "Bearer é".encode(),
        }
        for name, value in cases.items():
            for method in ("GET", "POST", "DELETE"):
                with self.subTest(name, method=method):
                    headers = {} if value is None else {"Authorization": value}
                    response = httpx.request(method, self.url, headers=headers)
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(response.headers["www-authenticate"], "Bearer")

    def test_rejects_repeated_header(self):
        headers = [("Authorization", f"Bearer {TOKEN}"), ("Authorization", "Bearer nope")]
        self.assertEqual(httpx.post(self.url, headers=headers).status_code, 401)

    def test_client_with_token_can_list_tools(self):
        async def list_tools():
            headers = {"Authorization": f"Bearer {TOKEN}"}
            async with streamablehttp_client(self.url, headers=headers) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    return {tool.name for tool in (await session.list_tools()).tools}

        names = asyncio.run(list_tools())
        self.assertIn("netbox_get_objects", names)
        self.assertIn("netbox_bulk_delete_objects", names)

    def test_empty_token_is_refused(self):
        with self.assertRaises(ValueError):
            BearerAuthMiddleware(mcp.streamable_http_app, "")


if __name__ == "__main__":
    unittest.main()
