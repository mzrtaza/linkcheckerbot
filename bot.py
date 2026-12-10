"""
Always-on version of the bot (your Mac, Railway or Heroku).
For the free Vercel version, see api/index.py instead.

Run it with:  .venv/bin/python bot.py
"""

import asyncio
import logging

from dotenv import load_dotenv

load_dotenv()
logging.basicConfig(
    format="%(asctime)s %(levelname)s %(message)s",
    level=logging.INFO,
    handlers=[logging.FileHandler("bot.log"), logging.StreamHandler()],
)

import os  # noqa: E402

from telegram import Update  # noqa: E402
from telegram.constants import ChatAction  # noqa: E402
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters  # noqa: E402

import core  # noqa: E402


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(core.START_TEXT)


async def my_id(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(f"Your Telegram ID is {update.effective_user.id}")


async def handle_message(update: Update, context: ContextTypes.DEFAULT_TYPE):
    msg = update.message
    if not core.is_allowed(update.effective_user.id):
        core.log.info("Blocked user %s", update.effective_user.id)
        await msg.reply_text(core.PRIVATE_TEXT)
        return
    links = core.links_in_message(msg.to_dict())
    if not links:
        await msg.reply_text(core.NO_LINK_TEXT)
        return
    for url in links:
        status = await msg.reply_text(core.CHECKING_TEXT)

        async def keep_typing():
            while True:
                await context.bot.send_chat_action(msg.chat_id, ChatAction.TYPING)
                await asyncio.sleep(4)

        typing = asyncio.create_task(keep_typing())
        try:
            reply = await core.check_link(url)
        except Exception:
            core.log.exception("Check failed for %s", url)
            reply = "Something went wrong checking that link. Treat it as unsafe until you're sure."
        finally:
            typing.cancel()
        await status.edit_text(reply, disable_web_page_preview=True)


def main():
    app = Application.builder().token(os.environ["TELEGRAM_TOKEN"]).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("myid", my_id))
    app.add_handler(MessageHandler((filters.TEXT | filters.CAPTION) & ~filters.COMMAND, handle_message))
    print("Link checker bot is running. Press Ctrl+C to stop.")
    app.run_polling()


if __name__ == "__main__":
    main()
