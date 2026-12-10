"""
Free Vercel version of the bot. Vercel runs this one file.

  POST /api/telegram   Telegram sends each new message here. The bot
                       checks the links, replies, and goes back to sleep.
  GET  /api/setup      Open once in a browser to connect Telegram to it.
"""

import asyncio
import hashlib
import json
import logging
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import httpx  # noqa: E402

import core  # noqa: E402

logging.basicConfig(format="%(levelname)s %(message)s", level=logging.INFO)

TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
API = f"https://api.telegram.org/bot{TOKEN}"
# Telegram sends this secret with every message, so nobody else can
# pretend to be Telegram and make the bot spend your API credit.
SECRET = hashlib.sha256(("linkbot" + TOKEN).encode()).hexdigest()[:32]


async def send(chat_id: int, text: str) -> int | None:
    """Send a message and return its id (so it can be edited later)."""
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(f"{API}/sendMessage", json={
            "chat_id": chat_id, "text": text,
            "link_preview_options": {"is_disabled": True},
        })
        return r.json().get("result", {}).get("message_id")


async def edit(chat_id: int, message_id: int, text: str):
    async with httpx.AsyncClient(timeout=15) as c:
        await c.post(f"{API}/editMessageText", json={
            "chat_id": chat_id, "message_id": message_id, "text": text,
            "link_preview_options": {"is_disabled": True},
        })


async def keep_typing(chat_id: int):
    """Telegram's "typing..." only lasts ~5 seconds, so repeat it until cancelled."""
    async with httpx.AsyncClient(timeout=10) as c:
        while True:
            try:
                await c.post(f"{API}/sendChatAction", json={"chat_id": chat_id, "action": "typing"})
            except httpx.HTTPError:
                pass
            await asyncio.sleep(4)


async def handle(update: dict):
    msg = update.get("message") or update.get("channel_post")
    if not msg:
        return
    chat_id = msg["chat"]["id"]
    user_id = (msg.get("from") or {}).get("id")
    text = (msg.get("text") or "").strip()

    if text.startswith("/start"):
        await send(chat_id, core.START_TEXT)
        return
    if text.startswith("/myid"):
        await send(chat_id, f"Your Telegram ID is {user_id}")
        return
    if not core.is_allowed(user_id):
        core.log.info("Blocked user %s", user_id)
        await send(chat_id, core.PRIVATE_TEXT)
        return
    links = core.links_in_message(msg)
    if not links:
        await send(chat_id, core.NO_LINK_TEXT)
        return
    for url in links:
        status = await send(chat_id, core.CHECKING_TEXT)
        typing = asyncio.create_task(keep_typing(chat_id))
        try:
            reply = await core.check_link(url)
        except Exception:
            core.log.exception("Check failed for %s", url)
            reply = "Something went wrong checking that link. Treat it as unsafe until you're sure."
        finally:
            typing.cancel()
        if status:
            await edit(chat_id, status, reply)  # swap "Checking..." for the result
        else:
            await send(chat_id, reply)


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.headers.get("X-Telegram-Bot-Api-Secret-Token") != SECRET:
            self.send_response(403)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", 0))
        try:
            update = json.loads(self.rfile.read(length) or b"{}")
            asyncio.run(handle(update))
        except Exception:
            core.log.exception("Update failed")
        # Always say OK, otherwise Telegram keeps resending the same message.
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def do_GET(self):
        # Vercel renames every address to /api/index, so the original one
        # comes through as ?route=... (and in some headers as a backup).
        original = " ".join([self.path, self.headers.get("x-matched-path", ""),
                             self.headers.get("x-forwarded-uri", "")])
        if "setup" in original:
            return self.connect_telegram()
        self._reply("Link checker bot is awake. Open /api/setup to connect Telegram.")

    def connect_telegram(self):
        token = TOKEN
        if not token:
            return self._reply("TELEGRAM_TOKEN isn't set yet. Add it in Vercel → Settings → "
                               "Environment Variables, then redeploy and open this page again.")
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return self._reply("ANTHROPIC_API_KEY isn't set yet. Add it in Vercel → Settings → "
                               "Environment Variables, then redeploy and open this page again.")

        host = self.headers.get("Host")
        r = httpx.post(f"https://api.telegram.org/bot{token}/setWebhook", json={
            "url": f"https://{host}/api/telegram",
            "secret_token": SECRET,
            "allowed_updates": ["message"],
            "drop_pending_updates": True,
        }, timeout=15)
        result = r.json()
        if result.get("ok"):
            self._reply(f"Done. Telegram will now send messages to https://{host}/api/telegram\n\n"
                        "Go to your bot in Telegram and send it a link.")
        else:
            self._reply("Telegram said no: " + json.dumps(result.get("description")) +
                        "\n\nCheck TELEGRAM_TOKEN is the full token from @BotFather.")

    def _reply(self, text: str):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(text.encode())
