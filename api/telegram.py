"""
Free Vercel version of the bot.

Instead of running all the time, Vercel wakes this file up each time
Telegram sends it a message (a "webhook"). It checks the links, replies,
and goes back to sleep. Open /api/setup once to connect it to Telegram.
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


async def send(chat_id: int, text: str):
    async with httpx.AsyncClient(timeout=15) as c:
        await c.post(f"{API}/sendMessage", json={
            "chat_id": chat_id, "text": text,
            "link_preview_options": {"is_disabled": True},
        })


async def typing(chat_id: int):
    async with httpx.AsyncClient(timeout=10) as c:
        await c.post(f"{API}/sendChatAction", json={"chat_id": chat_id, "action": "typing"})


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
        await typing(chat_id)
        try:
            reply = await core.check_link(url)
        except Exception:
            core.log.exception("Check failed for %s", url)
            reply = f"Something went wrong checking {url}. Treat it as unsafe until you're sure."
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
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Link checker bot is awake. Open /api/setup to connect Telegram.")
