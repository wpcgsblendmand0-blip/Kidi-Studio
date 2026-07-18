# Kidi Studio Portal — Admin-Embedded Edition

Still one file: `main.py`. Now it opens as its own native app window, logs
you in automatically as the Owner with no password, starts a Cloudflare
Tunnel by itself, and shows you a QR code + link to send friends.

## 1. Install (once)

Requires Python 3.10+.

```
pip install -r requirements.txt
```

**Windows note on the embedded window:** `pywebview` uses Microsoft's
WebView2, which ships with Windows 10/11 already if you have an up-to-date
Edge browser. If your PC doesn't have it, install the "WebView2 Runtime"
(free, from Microsoft) — search "WebView2 Runtime download." If it's ever
missing, `main.py` still works, it just opens your default browser instead
of a native window, so nothing breaks either way.

## 2. Get `cloudflared` (for the public link)

Download `cloudflared-windows-amd64.exe` from
https://github.com/cloudflare/cloudflared/releases, rename it to
`cloudflared.exe`, and put it in the same folder as `main.py`. That's the
whole setup — no Cloudflare account needed for this quick-tunnel mode.

If you skip this step, `main.py` still runs fine locally; you just won't get
an automatic public link (the Owner Control tab will tell you it's missing).

## 3. Set your name (optional)

Open `main.py`, near the top:
```python
OWNER_USERNAME = os.environ.get("OWNER_USERNAME", "owner")
```
Change `"owner"` to whatever name you want to show up as in chat. There's no
password to set — you don't need one.

## 4. Run it

```
python main.py
```

What you'll see:
1. A console line confirming your Owner name.
2. A native window opens, already logged in as you. No login screen.
3. Click **Owner Control** in the sidebar — within a few seconds your
   Cloudflare link and a QR code appear there automatically.

## 5. Invite a friend

In **Owner Control → Access tokens**, type their name and click
**Generate token**. You get back something like `9F3A2B1C`. Send that token
to your friend privately (text, DM, whatever) along with the link/QR from
the same screen.

Your friend opens the link, sees one box — **Access token** — types the
code in, and they're in. No username, no password, no registration form.
That token *is* their credential from then on, so treat it like a shared
password: if it leaks, **Revoke** it from the same screen and issue a new one.

## Why you never need a password, and why that's still safe

Every time you run `main.py`, it generates a random, single-use secret in
memory. Your embedded window is opened with that secret in its very first
request, the server checks it, logs you in as Owner, and immediately burns
it — it can never be used again, and it's never sent anywhere over the
Cloudflare link, so a friend (or a stranger with the link) has no way to see
or reuse it. If you close the app and reopen it, a brand new secret is
generated for that session.

This only works because *you* are the one launching `main.py` on your own
PC. If someone else got physical/remote access to your machine, they could
also just run `main.py` themselves and get the same auto-login — so normal
computer security (don't share your PC login, keep it updated) is what's
actually protecting the Owner seat, same as it would be for any admin tool
running locally.

## Upgrading to a permanent Cloudflare link later

The quick tunnel gives you a new `*.trycloudflare.com` address every time
you restart `main.py`. If you want the same address every time (e.g.
`studio.yourdomain.com`), that needs a Cloudflare account + a domain and a
named tunnel — happy to build that automation too if you want it; it's a
bit more setup (`cloudflared tunnel login`, `create`, `route dns`) but then
runs itself the same way.

## What's in the box

- **Owner auto-login**: single-use in-memory secret, embedded window only.
- **Friend access**: token-only, no passwords, no registration form.
- **Chat**: WebSocket real-time, typing indicators, presence, markdown,
  auto-reconnect, paginated history.
- **Files**: upload/list/download/delete, 200MB cap (`MAX_UPLOAD_MB` in
  `main.py`).
- **Owner Control**: live Cloudflare link + QR, server stats, token
  generation/revocation, per-member mute/kick/ban/delete, full audit log
  (`audit_log` table).
- **Responsive**: same page becomes a bottom tab bar under ~760px width.
- **Storage**: SQLite (`kidi.db`, created next to `main.py`), zero setup.

## A note on how I verified this

I don't have internet access in the environment I built this in, so I
couldn't literally launch `cloudflared` or open a real `pywebview` window
here. I syntax-checked all the Python and JavaScript, and traced every code
path by hand (the boot-token redirect, the token-login flow, the tunnel
watcher regex). Please do a real first run before inviting anyone, and tell
me exactly what happens if something doesn't behave as described — I'll fix
it fast.
