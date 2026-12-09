import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from urllib.parse import quote, urlencode
from zoneinfo import ZoneInfo

import requests
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for

app = Flask(__name__)
HOST = os.environ.get("RENDER_EXTERNAL_URL", "")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_SECURE=HOST.startswith("https://"),
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=48_000,
)
CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID")
CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET")
OWNER = os.environ.get("OWNER_EMAIL", "").strip().casefold()
CALLBACK = os.environ.get("GOOGLE_REDIRECT_URI") or (HOST or "http://localhost:5000") + "/oauth/callback"
DATABASE = os.environ.get("DATABASE_PATH", "secretary.sqlite3")
GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me"
CALENDAR = "https://www.googleapis.com/calendar/v3/calendars/primary/events"
TOKEN = "https://oauth2.googleapis.com/token"
READ = "https://www.googleapis.com/auth/gmail.readonly"
SEND = "https://www.googleapis.com/auth/gmail.send"
EVENTS = "https://www.googleapis.com/auth/calendar.events.readonly"
SCOPES = f"openid email {READ} {SEND} {EVENTS}"
IS_CONFIGURED = bool(CLIENT_ID and CLIENT_SECRET and OWNER)
LOCAL_TIME = ZoneInfo(os.environ.get("APP_TIMEZONE", "Asia/Kolkata"))


@contextmanager
def database():
    with closing(sqlite3.connect(DATABASE)) as db, db:
        db.row_factory = sqlite3.Row
        yield db


with database() as db:
    db.executescript("""
        CREATE TABLE IF NOT EXISTS connections (sid TEXT PRIMARY KEY, token TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS drafts (
            id TEXT PRIMARY KEY, owner TEXT NOT NULL, detail TEXT NOT NULL,
            body TEXT NOT NULL, status TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS tasks (
            owner TEXT NOT NULL, id TEXT NOT NULL, title TEXT NOT NULL,
            done INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (owner, id)
        );
    """)


@app.before_request
def protect_forms():
    if request.endpoint == "health":
        return
    nonce = session.setdefault("csrf", secrets.token_urlsafe(24))
    if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", ""), nonce):
        abort(403)


@app.after_request
def protect_responses(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self' https://accounts.google.com; base-uri 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def access_token():
    if "access" not in g:
        with database() as db:
            row = db.execute("SELECT token FROM connections WHERE sid = ?", (session.get("sid"),)).fetchone()
        if row is None:
            raise ValueError("Connect your Google account first.")
        token = json.loads(row["token"])
        if token["expires_at"] < time.time() + 60:
            refreshed = exchange(grant_type="refresh_token", refresh_token=token.get("refresh_token", ""))
            token.update(refreshed, expires_at=time.time() + refreshed["expires_in"])
            with database() as db:
                db.execute("UPDATE connections SET token = ? WHERE sid = ?", (json.dumps(token), session["sid"]))
        g.access = token["access_token"]
    return g.access


def exchange(**params):
    response = requests.post(TOKEN, data=dict(params, client_id=CLIENT_ID, client_secret=CLIENT_SECRET), timeout=12)
    response.raise_for_status()
    return response.json()


def google(url, token, *, params=None, payload=None):
    response = requests.request(
        "POST" if payload is not None else "GET", url, params=params, json=payload,
        headers={"Authorization": f"Bearer {token}"}, timeout=12,
    )
    response.raise_for_status()
    return response.json()


@app.get("/health")
def health():
    return "ok"


@app.post("/connect")
def connect():
    if not IS_CONFIGURED:
        abort(503)
    state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    session["oauth"] = [state, verifier]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode({
        "client_id": CLIENT_ID, "redirect_uri": CALLBACK, "response_type": "code",
        "scope": SCOPES, "access_type": "offline", "prompt": "consent", "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256", "login_hint": OWNER,
    }))


@app.get("/oauth/callback")
def oauth_callback():
    state, verifier = session.pop("oauth", ("", ""))
    if not state or not hmac.compare_digest(state, request.args.get("state", "")):
        abort(403)
    if not request.args.get("code"):
        flash("Google access was declined. You can reconnect from the dashboard.")
        return redirect(url_for("dashboard"))
    try:
        token = exchange(code=request.args["code"], grant_type="authorization_code",
                         redirect_uri=CALLBACK, code_verifier=verifier)
        profile = google("https://openidconnect.googleapis.com/v1/userinfo", token["access_token"])
    except requests.RequestException:
        flash("Google sign-in failed. Check the OAuth settings and try again.")
        return redirect(url_for("dashboard"))
    if not profile.get("email_verified") or profile.get("email", "").casefold() != OWNER:
        abort(403)
    if not {READ, SEND, EVENTS}.issubset(token.get("scope", "").split()):
        flash("Grant Gmail read, Gmail send, and Calendar access to connect.")
        return redirect(url_for("dashboard"))
    sid = secrets.token_urlsafe(32)
    token["expires_at"] = time.time() + token["expires_in"]
    with database() as db:
        db.execute("DELETE FROM connections WHERE sid = ?", (session.get("sid"),))
        db.execute("INSERT INTO connections VALUES (?, ?)", (sid, json.dumps(token)))
    session.clear()
    session.update(sid=sid, account=OWNER)
    return redirect(url_for("dashboard"))


@app.post("/disconnect")
def disconnect():
    with database() as db:
        db.execute("DELETE FROM connections WHERE sid = ?", (session.get("sid"),))
    session.clear()
    return redirect(url_for("dashboard"))


def inbox(token, query, page):
    params = {"maxResults": 12, "labelIds": "INBOX", "q": query}
    if page:
        params["pageToken"] = page
    result = google(f"{GMAIL}/messages", token, params=params)

    def read(item):
        data = google(f"{GMAIL}/messages/{item['id']}", token, params={
            "format": "metadata", "metadataHeaders": ["Subject", "From", "List-Id", "Auto-Submitted"],
        })
        headers = {entry["name"].lower(): entry["value"] for entry in data["payload"].get("headers", [])}
        return dict(id=item["id"], subject=headers.get("subject") or "(No subject)",
                    sender=headers.get("from", ""), snippet=html.unescape(data.get("snippet", "")),
                    labels=data.get("labelIds", []), automated=("list-id" in headers or
                    headers.get("auto-submitted", "no").lower() != "no"))

    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(read, result.get("messages", []))), result.get("nextPageToken")


def upcoming(token):
    now = datetime.now(timezone.utc)
    result = google(CALENDAR, token, params={
        "timeMin": now.isoformat(), "timeMax": (now + timedelta(days=7)).isoformat(),
        "singleEvents": "true", "orderBy": "startTime", "maxResults": 20,
    })
    events = []
    for item in result.get("items", []):
        start = item["start"]
        when = start.get("date")
        if not when:
            when = datetime.fromisoformat(start["dateTime"]).astimezone(LOCAL_TIME).strftime("%a %d %b, %I:%M %p")
        events.append(dict(title=item.get("summary") or "Busy", when=when))
    return events


def suggested_task(mail):
    if mail.get("automated") or {"CATEGORY_PROMOTIONS", "CATEGORY_SOCIAL"} & set(mail["labels"]):
        return None
    text = f"{mail['subject']} {mail['snippet']}".casefold()
    if re.search(r"\b(urgent|overdue|asap|due today|by today|deadline)\b", text):
        return 0, "Review the deadline", mail
    if re.search(r"\b(please|could you|can you|action required|confirm|review|rsvp|follow up)\b", text):
        return 1, "Review and respond", mail
    if "IMPORTANT" in mail["labels"] and "UNREAD" in mail["labels"]:
        return 2, "Review important unread mail", mail
    return None


def task_owner():
    if session.get("account"):
        return session["account"]
    return "preview:" + session.setdefault("preview", secrets.token_urlsafe(18))


@app.get("/")
def dashboard():
    connected = bool(session.get("sid"))
    query, page = request.args.get("q", "")[:300], request.args.get("page")
    messages, events, next_page, errors = [], [], None, []
    owner = task_owner()
    if connected:
        try:
            token = access_token()
        except (ValueError, requests.RequestException):
            errors.append("Google session expired or is unavailable. Disconnect and reconnect to refresh access.")
        else:
            with ThreadPoolExecutor(max_workers=2) as pool:
                mail_job = pool.submit(inbox, token, query, page)
                calendar_job = pool.submit(upcoming, token)
                try:
                    messages, next_page = mail_job.result()
                except requests.RequestException:
                    errors.append("Gmail could not load. Refresh to try again.")
                try:
                    events = calendar_job.result()
                except requests.RequestException:
                    errors.append("Google Calendar could not load. Refresh to try again.")
    with database() as db:
        tasks = db.execute("SELECT * FROM tasks WHERE owner = ? ORDER BY done, rowid", (owner,)).fetchall()
        drafts = db.execute("SELECT * FROM drafts WHERE owner = ? ORDER BY rowid DESC", (owner,)).fetchall()
    saved = {task["id"] for task in tasks}
    suggestions = sorted((task for mail in messages if mail["id"] not in saved
                          and (task := suggested_task(mail))), key=lambda task: task[0])
    return render_template("dashboard.html", connected=connected, configured=IS_CONFIGURED,
                           account=session.get("account"), messages=messages, events=events,
                           next_page=next_page, query=query, errors=errors, suggestions=suggestions,
                           tasks=tasks, drafts=[(draft, json.loads(draft["detail"])) for draft in drafts])


@app.post("/tasks")
def add_task():
    title = request.form.get("title", "").strip()[:240]
    if not title:
        abort(400)
    mail_id = request.form.get("mail_id", "")
    if mail_id and (not session.get("sid") or not re.fullmatch("[a-fA-F0-9]+", mail_id)):
        abort(400)
    with database() as db:
        db.execute("INSERT OR IGNORE INTO tasks (owner, id, title) VALUES (?, ?, ?)",
                   (task_owner(), mail_id or secrets.token_hex(16), title))
    return redirect(url_for("dashboard") + "#tasks")


@app.post("/tasks/<task_id>/toggle")
def toggle_task(task_id):
    with database() as db:
        db.execute("UPDATE tasks SET done = 1 - done WHERE owner = ? AND id = ?", (task_owner(), task_id))
    return redirect(url_for("dashboard") + "#tasks")


def compose_reply(message, subject):
    content = message.get_body(preferencelist=("plain", "html"))
    body = content.get_content(errors="replace") if content else ""
    if not isinstance(body, str):
        body = ""
    if content and content.get_content_type() == "text/html":
        body = html.unescape(re.sub(r"<[^>]*>", " ", body))
    excerpt = re.split(r"\n\s*(?:On .+wrote:|>|--\s*$)", body, maxsplit=1, flags=re.MULTILINE)[0]
    source = f"{subject} {excerpt[:3500]}".casefold()
    if re.search(r"\b(meeting|availability|reschedule|rsvp|time works)\b", source):
        reply = "Thanks for reaching out. I’ll check my calendar and get back to you with my availability."
    elif re.search(r"\b(review|feedback|approve)\b", source):
        reply = "Thanks for sending this over. I’ll review it and follow up with my feedback."
    elif re.search(r"\b(deadline|due|urgent)\b", source):
        reply = "Thanks for flagging this. I’ll check what’s needed and get back to you with an update."
    else:
        topic = re.sub(r"^(?:(?:re|fwd?):\s*)+", "", subject, flags=re.IGNORECASE)
        reply = f"Thanks for your email about {topic[:140]}. I’ll take a look and get back to you." if topic else (
            "Thanks for your email. I’ll take a look and get back to you.")
    return f"Hi,\n\n{reply}\n\nBest,"


@app.post("/drafts/from/<message_id>")
def generate_draft(message_id):
    if not session.get("sid") or not re.fullmatch("[a-fA-F0-9]+", message_id):
        abort(403)
    try:
        data = google(f"{GMAIL}/messages/{quote(message_id)}", access_token(), params={"format": "raw"})
    except (requests.RequestException, ValueError):
        flash("The source email could not be loaded. Reconnect to Google if the problem continues.")
        return redirect(url_for("dashboard"))
    raw = data["raw"]
    message = BytesParser(policy=policy.default).parsebytes(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    address = message["Reply-To"] or message["From"]
    recipients = getattr(address, "addresses", ())
    parent_id = str(message["Message-ID"] or "").strip()
    if len(recipients) != 1 or not recipients[0].domain or not re.fullmatch(r"<[^<>\s]+>", parent_id):
        flash("This email has no unambiguous reply address or message ID. Reply from Gmail.")
        return redirect(url_for("dashboard"))
    subject = str(message["Subject"] or "")
    reply_subject = subject if re.match(r"re:", subject, re.IGNORECASE) else f"Re: {subject}"
    draft_id = secrets.token_urlsafe(18)
    detail = dict(to=recipients[0].addr_spec, subject=reply_subject, thread=data["threadId"],
                  parent=parent_id, references=" ".join(re.findall(r"<[^<>\s]+>", str(message["References"] or ""))[-20:]))
    with database() as db:
        db.execute("INSERT INTO drafts VALUES (?, ?, ?, ?, 'pending')",
                   (draft_id, task_owner(), json.dumps(detail), compose_reply(message, subject)))
    return redirect(url_for("dashboard") + "#" + draft_id)


@app.post("/drafts/<draft_id>")
def act_on_draft(draft_id):
    if not session.get("sid"):
        abort(403)
    owner = task_owner()
    action = request.form.get("action")
    body = request.form.get("body", "").strip()
    if action not in {"save", "discard", "send"} or (action != "discard" and not 0 < len(body) <= 12000):
        abort(400)
    if action == "send":
        try:
            token = access_token()
        except (requests.RequestException, ValueError):
            flash("Reconnect Google before approving this reply.")
            return redirect(url_for("dashboard") + "#" + draft_id)
    with database() as db:
        draft = db.execute("SELECT * FROM drafts WHERE id = ? AND owner = ? AND status = 'pending'",
                           (draft_id, owner)).fetchone()
        if draft is None:
            abort(409)
        status = {"save": "pending", "discard": "discarded", "send": "sending"}[action]
        affected = db.execute(
            "UPDATE drafts SET status = ?, body = ? WHERE id = ? AND owner = ? AND status = 'pending'",
            (status, "" if action == "discard" else body, draft_id, owner),
        ).rowcount
        if affected != 1:
            abort(409)
    if action == "send":
        detail = json.loads(draft["detail"])
        message = EmailMessage()
        message["From"] = owner
        message["To"] = detail["to"]
        message["Subject"] = detail["subject"]
        message["In-Reply-To"] = detail["parent"]
        message["References"] = f"{detail['references']} {detail['parent']}".strip()
        message.set_content(body)
        raw = base64.urlsafe_b64encode(message.as_bytes()).decode()
        try:
            google(f"{GMAIL}/messages/send", token, payload={"raw": raw, "threadId": detail["thread"]})
        except requests.HTTPError as exc:
            status = "pending" if 400 <= exc.response.status_code < 500 else "verify in Gmail"
            flash("Gmail rejected the reply. Check access before trying again." if status == "pending" else
                  "Gmail did not confirm delivery. Check Sent mail before sending another reply.")
        except requests.RequestException:
            status = "verify in Gmail"
            flash("Gmail did not confirm delivery. Check Sent mail before sending another reply.")
        else:
            status = "sent"
            flash("Approved reply sent.")
        with database() as db:
            db.execute("UPDATE drafts SET status = ? WHERE id = ? AND owner = ?", (status, draft_id, owner))
    return redirect(url_for("dashboard") + "#drafts")


if __name__ == "__main__":
    app.run()
