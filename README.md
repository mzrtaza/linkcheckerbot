# Link Checker bot

A private Telegram bot for you and your family. Send or forward it a link (or a whole scam text) and it replies with:

- 🚫 **Likely scam**, ⚠️ **Be careful**, or 🟢 **No warning signs found** (it never says "safe")
- where the link really goes
- a short summary of what's on the page
- the reasons, and what to do

## How it checks a link

These are the same kinds of checks professional scanners and phishing researchers use, picked so they're all free.

**1. Follow the link.** It goes through every redirect, so a bit.ly link shows its real destination. It downloads the page's raw text only and never runs it, so checking can't infect anything. It won't open links pointing at your home network.

**2. Look at the address.**
- Uses a brand's name but isn't the brand's real site (`royalmail-redelivery.top`)
- Misspelled brands (`paypa1`, `arnazon`, `pypal`)
- Look-alike foreign letters, bare IP addresses, `@` tricks, lots of dots
- Cheap endings common in scam texts (.top, .xyz, .help...)
- Shortened links, and free page builders anyone can use (sites.google.com, vercel.app...)

**3. Read the page.**
- Asks for a password or card/bank details
- Forms that send what you type to a different website
- Calls itself "Royal Mail" or "HMRC" but isn't on their real site
- Scrambled code, automatic jumps elsewhere, hidden frames
- Downloads an app or file (.apk, .exe) instead of a page

**4. Cloaking test.** It opens the link twice, once as an iPhone and once as a computer. Scam sites often show phones the scam and checkers something harmless.

**5. Security certificate.** Is the padlock valid?

**6. Website age.** From the official domain registry (RDAP), or the public certificate logs as a backup. Most scam sites are days or weeks old.

**7. Popularity.** Is the site in the Tranco top 1 million?

**8. Blocklists of known bad sites.**
- Google Safe Browsing (what Chrome and Safari use)
- VirusTotal (70+ security companies at once; looked up only, never submitted, so private links stay private)
- URLhaus by abuse.ch (malware links)
- Quad9 and Cloudflare security DNS (block millions of bad domains)

**9. Claude Haiku** reads all of the above plus the page text, writes the summary and explanation, and can make the verdict *more* cautious if the page text is obviously a scam. It can never make it *less* cautious.

### How the verdict is decided

Fixed rules decide, not the AI:

- **Scam:** any blocklist hit, or pretends to be a brand *and* asks for a password/card or is under a month old, or several strong red flags together
- **Be careful:** any strong or medium red flag, a couple of weak ones on an unpopular site, a page that wouldn't open, or blocklists that couldn't be reached
- **No warning signs found:** everything else

### What it can't catch

- A brand-new scam site that isn't on any blocklist yet and has a clean-looking address
- Sites that only show the scam to UK visitors, if the bot is hosted abroad
- Pages that build everything with code (the bot reads raw text, it doesn't run scripts)

That's why it never says "safe".

## Set up on your Mac

```bash
cd linkbot
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
open -e .env
```

Fill in `.env` (instructions are inside it), then run:

```bash
.venv/bin/python bot.py
```

Everyone sends the bot `/myid`. Put all the IDs in `ALLOWED_USER_IDS` and restart.

## Run it 24/7 for free (Vercel)

On Vercel the bot doesn't run all the time. Telegram wakes it up for each message (`api/telegram.py`), so it fits Vercel's free plan.

1. Vercel project → Settings → Environment Variables. Add the same names as in `.env.example` (at least `TELEGRAM_TOKEN` and `ANTHROPIC_API_KEY`).
2. Deployments → latest → Redeploy, so it picks up the variables.
3. Open `https://<your-project>.vercel.app/api/setup` once. This connects Telegram to the bot.
4. Send your bot `/myid`, add the number to `ALLOWED_USER_IDS`, and redeploy.

Errors show under the project's Logs tab.

Running on your Mac instead (`python bot.py`) still works, but stop the Vercel one first, because Telegram can only send messages to one of them. To switch back from Vercel, open `https://api.telegram.org/bot<TOKEN>/deleteWebhook`.

## Costs

Everything is free except Claude: about 0.03p per link on Haiku. Free-key limits: VirusTotal is 4 lookups a minute and 500 a day, which is plenty for a family. The same link checked twice within an hour reuses the first answer.

Problems are written to `bot.log`.
