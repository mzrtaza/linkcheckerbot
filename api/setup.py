"""
Open https://<your-vercel-address>/api/setup once in your browser.
It tells Telegram to send the bot's messages to this Vercel address.
Safe to open again any time; it just sets the same thing again.
"""

import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler

import httpx


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        token = os.environ.get("TELEGRAM_TOKEN", "")
        if not token:
            return self._reply("TELEGRAM_TOKEN isn't set yet. Add it in Vercel → Settings → "
                               "Environment Variables, then redeploy and open this page again.")
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return self._reply("ANTHROPIC_API_KEY isn't set yet. Add it in Vercel → Settings → "
                               "Environment Variables, then redeploy and open this page again.")

        host = self.headers.get("Host")
        secret = hashlib.sha256(("linkbot" + token).encode()).hexdigest()[:32]
        r = httpx.post(f"https://api.telegram.org/bot{token}/setWebhook", json={
            "url": f"https://{host}/api/telegram",
            "secret_token": secret,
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
