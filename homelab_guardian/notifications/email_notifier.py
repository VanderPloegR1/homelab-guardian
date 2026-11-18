"""Email notification channel with a durable outbox and bounce handling.

Flow
  notify()/send_text()  -> enqueue a row in the email_outbox table, then try to
                           deliver it straight away (flush_outbox).
  flush_outbox()        -> SMTP-submit every due row. Accepted -> 'sent'.
                           Transient failure (connection error, 4xx) -> stays
                           'queued' with exponential backoff. Permanent 5xx at
                           submission -> 'failed'. Rows older than
                           retry.max_age_hours give up as 'failed'.
  poll_bounces()        -> (optional, IMAP) read delivery status notifications
                           (RFC 3464 DSNs) that came back to the sender mailbox,
                           match them to the outbox by ENVID / Message-ID, and:
                             failed 5.x.x -> 'bounced' (permanent)
                             failed 4.x.x -> re-queued for another attempt
                             delayed      -> 'delayed' (the MTA is still trying)
  delivery_checks()     -> an `email_delivery` HealthCheck so a broken alert
                           path shows up on the dashboard, in reports and to an
                           attached agent like any other problem.

The serve/--interval loop calls run_maintenance() about once a minute, so a
queued alert is retried without waiting for the next scan.

Like the Telegram notifier, nothing here raises into the scan: a failed
notification must never fail the scan that produced it. Standard library only.
"""
from __future__ import annotations

import email
import html
import imaplib
import re
import secrets as _secrets
import smtplib
import ssl
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage, Message
from email.parser import HeaderParser
from email.utils import formatdate, make_msgid
from typing import Any, Callable

from homelab_guardian import db
from homelab_guardian.alerting import AlertEvents
from homelab_guardian.models import HealthCheck, HealthStatus
from homelab_guardian.notifications.telegram_notifier import VALID_SEND_ON, should_notify
from homelab_guardian.reports.markdown_report import overall_status

DEFAULT_PASSWORD_ENV = "GUARDIAN_SMTP_PASSWORD"
BACKOFF_MINUTES = (1, 2, 5, 10, 20, 30, 60)
EVIDENCE_CHARS = 600
LATE_PREFIX_MINUTES = 10  # retries older than this get "[delayed from HH:MM]" in the subject

STATUS_TAG = {"critical": "[CRIT]", "warning": "[WARN]", "ok": "[ OK ]", "unknown": "[ ?? ]"}

# The bounce poll runs at most every imap.poll_minutes per process.
_last_bounce_poll: dict[str, float] = {}


class SmtpPermanentError(Exception):
    """The SMTP server rejected the message outright (5xx); retrying will not help."""


# --------------------------------------------------------------------- config

def _resolve(secrets: Any, name: str) -> str:
    import os

    if not name:
        return ""
    if secrets is not None:
        return secrets.get(name) or ""
    return os.getenv(name, "")


def _smtp_cfg(config: dict[str, Any]) -> dict[str, Any]:
    return config.get("smtp", {}) or {}


def _recipients(config: dict[str, Any]) -> list[str]:
    to = config.get("to") or []
    if isinstance(to, str):
        to = [a for a in to.split(",")]
    return [str(a).strip() for a in to if str(a).strip()]


def _retry_cfg(config: dict[str, Any]) -> dict[str, Any]:
    return config.get("retry", {}) or {}


def _backoff(attempts: int) -> timedelta:
    minutes = BACKOFF_MINUTES[min(max(attempts, 1), len(BACKOFF_MINUTES)) - 1]
    return timedelta(minutes=minutes)


def _db_path(full_config: dict[str, Any] | None) -> str:
    return ((full_config or {}).get("app", {}) or {}).get("database_path", "data/guardian.sqlite")


# --------------------------------------------------------------------- formatting

def _evidence_text(ev: Any) -> str:
    import json

    if not ev:
        return ""
    text = json.dumps(ev, default=str, sort_keys=True)
    return text if len(text) <= EVIDENCE_CHARS else text[:EVIDENCE_CHARS] + " ...(truncated)"


def build_subject(checks: list[HealthCheck], events: AlertEvents, prefix: str | None = None) -> str:
    crit = [e for e in events.confirmed if e.get("current_status") == "critical"]
    other = [e for e in events.confirmed if e.get("current_status") != "critical"]
    parts = []
    if crit:
        parts.append(f"CRITICAL x{len(crit)}")
    if other:
        parts.append(f"warning x{len(other)}")
    if events.recovered:
        parts.append(f"recovered x{len(events.recovered)}")
    names = [str(e.get("name") or e.get("id")) for e in (crit + other or events.recovered)][:3]
    head = ", ".join(parts) or f"status {overall_status(checks)}"
    tail = f": {', '.join(names)}" if names else ""
    label = f"{prefix} - " if prefix else ""
    return f"[Guardian] {label}{head}{tail}"[:200]


def build_body(
    checks: list[HealthCheck],
    events: AlertEvents,
    scan_id: int | None,
    prefix: str | None = None,
    dashboard_url: str = "",
) -> str:
    by_id = {c.id: c for c in checks}
    visible = [c for c in checks if not c.acknowledged]
    counts = {s: sum(1 for c in visible if c.status == s) for s in STATUS_TAG}
    overall = overall_status(checks)
    out: list[str] = []
    if prefix:
        out += [prefix, ""]
    out += [
        f"Homelab Guardian - overall status: {overall.upper()}",
        f"Scan #{scan_id}: {counts['critical']} critical, {counts['warning']} warning, "
        f"{counts['unknown']} unknown, {counts['ok']} ok",
        "",
    ]

    def block(event: dict[str, Any]) -> list[str]:
        cur = str(event.get("current_status") or "unknown")
        check = by_id.get(str(event.get("id") or ""))
        lines = [
            f"{STATUS_TAG.get(cur, '[ ?? ]')} {event.get('name') or event.get('id')}",
            f"    check id : {event.get('id')}",
            f"    status   : {event.get('previous_status')} -> {cur} (held {event.get('scans_observed')} scan(s))",
        ]
        if event.get("summary"):
            lines.append(f"    summary  : {event['summary']}")
        if check is not None:
            if check.recommended_action and cur != "ok":
                lines.append(f"    suggested: {check.recommended_action}")
            ev = _evidence_text(check.evidence)
            if ev:
                lines.append(f"    evidence : {ev}")
        return lines + [""]

    if events.confirmed:
        out += ["== New problems ==", ""]
        for e in events.confirmed:
            out += block(e)
    if events.recovered:
        out += ["== Recovered ==", ""]
        for e in events.recovered:
            out += block(e)
    if not events.any:
        ongoing = [c for c in visible if c.status in {"critical", "warning"}]
        if ongoing:
            out += ["== Ongoing problems ==", ""]
            out += [f"{STATUS_TAG.get(c.status)} {c.name}: {c.summary}" for c in ongoing[:10]] + [""]

    out.append("--")
    if dashboard_url:
        out.append(f"Dashboard: {dashboard_url}")
    out.append('Mute a check: guardian ack <check id> --note "why" --days 7')
    return "\n".join(out) + "\n"


def html_to_text(text: str) -> str:
    """For reusing Guardian's Telegram-style HTML snippets (e.g. the overdue
    fallback message) as a plain-text email body."""
    return html.unescape(re.sub(r"<[^>]+>", "", text))


# --------------------------------------------------------------------- queue + send

def _new_envid() -> str:
    # RFC 3461 ENVID is xtext; keep it to [A-Za-z0-9-] so no encoding is needed.
    return f"guardian-{int(time.time())}-{_secrets.token_hex(6)}"


def enqueue(conn, config: dict[str, Any], subject: str, body: str, kind: str = "alert") -> int | None:
    recipients = _recipients(config)
    if not recipients:
        print("Email notifier: enabled but no 'to' recipients are configured.")
        return None
    return db.enqueue_email(conn, subject, body, recipients, _new_envid(), kind=kind)


def _build_message(config: dict[str, Any], row: dict[str, Any], now: datetime) -> EmailMessage:
    sender = str(config.get("from") or _smtp_cfg(config).get("username") or "")
    msg = EmailMessage()
    subject = row["subject"]
    created = datetime.fromisoformat(row["created_at"])
    if now - created > timedelta(minutes=LATE_PREFIX_MINUTES):
        local = created.astimezone().strftime("%H:%M")
        subject = f"[delayed from {local}] {subject}"
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(row["recipients"])
    msg["Date"] = formatdate(localtime=True)
    domain = sender.rsplit("@", 1)[-1].strip(" >") or "homelab-guardian.local"
    msg["Message-ID"] = row.get("message_id") or make_msgid(idstring=row["envid"], domain=domain)
    msg["X-Guardian-Envid"] = row["envid"]
    if row.get("kind") == "alert" and "CRITICAL" in row["subject"]:
        msg["X-Priority"] = "1"
        msg["Importance"] = "high"
    msg.set_content(row["body"])
    return msg


def _default_smtp_factory(smtp: dict[str, Any]) -> smtplib.SMTP:
    host = str(smtp.get("host") or "")
    port = int(smtp.get("port") or 587)
    security = str(smtp.get("security") or "starttls").lower()
    timeout = float(smtp.get("timeout", 30))
    ctx = ssl.create_default_context()
    if security == "ssl":
        client: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx)
    else:
        client = smtplib.SMTP(host, port, timeout=timeout)
        if security == "starttls":
            client.starttls(context=ctx)
    return client


def _submit(client: smtplib.SMTP, msg: EmailMessage, envid: str, sender: str, recipients: list[str]) -> dict:
    client.ehlo_or_helo_if_needed()
    mail_options: list[str] = []
    rcpt_options: list[str] = []
    if client.has_extn("dsn"):
        # Ask the MTA to send a delivery status notification on failure or
        # delay, return headers only, and quote our ENVID so poll_bounces can
        # match it back to this outbox row.
        mail_options = ["RET=HDRS", f"ENVID={envid}"]
        rcpt_options = ["NOTIFY=FAILURE,DELAY"]
    try:
        return client.send_message(msg, from_addr=sender, to_addrs=recipients,
                                   mail_options=mail_options, rcpt_options=rcpt_options)
    except smtplib.SMTPRecipientsRefused as exc:
        codes = [code for code, _ in exc.recipients.values()]
        if codes and all(500 <= c < 600 for c in codes):
            raise SmtpPermanentError(f"all recipients refused: {exc.recipients}") from exc
        raise
    except (smtplib.SMTPSenderRefused, smtplib.SMTPDataError) as exc:
        if 500 <= int(exc.smtp_code) < 600:
            raise SmtpPermanentError(f"{exc.smtp_code} {exc.smtp_error!r}") from exc
        raise


def flush_outbox(
    config: dict[str, Any],
    conn,
    secrets: Any = None,
    now: datetime | None = None,
    smtp_factory: Callable[[dict[str, Any]], smtplib.SMTP] | None = None,
) -> dict[str, int]:
    """Try to deliver every due queued email. Never raises."""
    stats = {"sent": 0, "retry": 0, "failed": 0}
    if not config.get("enabled", False):
        return stats
    now = now or datetime.now(timezone.utc)
    due = db.due_emails(conn, now=now)
    if not due:
        return stats

    smtp = _smtp_cfg(config)
    sender = str(config.get("from") or smtp.get("username") or "")
    envelope_from = str(smtp.get("envelope_from") or smtp.get("username") or sender)
    if "<" in envelope_from:
        envelope_from = envelope_from.split("<", 1)[1].rstrip(">").strip()
    max_age = timedelta(hours=float(_retry_cfg(config).get("max_age_hours", 24)))
    factory = smtp_factory or _default_smtp_factory
    client: smtplib.SMTP | None = None

    def give_up_or_retry(row: dict[str, Any], error: str) -> None:
        attempts = row["attempts"] + 1
        if now - datetime.fromisoformat(row["created_at"]) >= max_age:
            db.update_email(conn, row["id"], status="failed", attempts=attempts,
                            last_error=f"gave up after {attempts} attempt(s): {error}")
            stats["failed"] += 1
        else:
            db.update_email(conn, row["id"], attempts=attempts, last_error=error,
                            next_attempt_at=(now + _backoff(attempts)).isoformat())
            stats["retry"] += 1

    try:
        try:
            client = factory(smtp)
            if smtp.get("username"):
                client.login(str(smtp["username"]),
                             _resolve(secrets, str(smtp.get("password_env") or DEFAULT_PASSWORD_ENV)))
        except Exception as exc:  # noqa: BLE001 - server down / auth: retry the whole batch later
            error = f"SMTP connect/login failed: {exc!r}"
            print(f"Email notifier: {error}")
            for row in due:
                give_up_or_retry(row, error)
            return stats

        for row in due:
            msg = _build_message(config, row, now)
            try:
                refused = _submit(client, msg, row["envid"], envelope_from, row["recipients"])
            except SmtpPermanentError as exc:
                db.update_email(conn, row["id"], status="failed", attempts=row["attempts"] + 1,
                                last_error=f"rejected by SMTP server: {exc}", message_id=msg["Message-ID"])
                stats["failed"] += 1
                print(f"Email notifier: permanently rejected '{row['subject']}': {exc}")
                continue
            except Exception as exc:  # noqa: BLE001 - transient; keep the rest queued too
                give_up_or_retry(row, f"send failed: {exc!r}")
                print(f"Email notifier: send failed, queued for retry: {exc!r}")
                break
            note = f"some recipients refused: {refused}" if refused else ""
            db.update_email(conn, row["id"], status="sent", attempts=row["attempts"] + 1,
                            sent_at=now.isoformat(), message_id=msg["Message-ID"], last_error=note)
            stats["sent"] += 1
            print(f"Email notifier: sent '{msg['Subject']}'.")
    finally:
        if client is not None:
            try:
                client.quit()
            except Exception:  # nosec B110 - closing a dead connection
                pass
    return stats


def notify(
    config: dict[str, Any],
    checks: list[HealthCheck],
    events: AlertEvents,
    scan_id: int | None,
    secrets: Any = None,
    force: bool = False,
    prefix: str | None = None,
    conn=None,
    full_config: dict[str, Any] | None = None,
) -> bool:
    """Queue (and try to send) an alert email. Returns True once the email is
    safely queued, since the outbox retries it; a False means nothing was
    queued (disabled, not due under send_on, or misconfigured). Never raises."""
    if not config.get("enabled", False):
        return False
    send_on = str(config.get("send_on", "changes")).lower()
    if send_on not in VALID_SEND_ON:
        print(f"Email notifier: invalid send_on '{send_on}', expected one of {sorted(VALID_SEND_ON)}.")
        return False
    if not force and not should_notify(send_on, events):
        return False
    subject = build_subject(checks, events, prefix=prefix)
    body = build_body(checks, events, scan_id, prefix=prefix, dashboard_url=str(config.get("dashboard_url") or ""))
    return send_text(config, subject, body, secrets=secrets, conn=conn, full_config=full_config)


def send_text(
    config: dict[str, Any],
    subject: str,
    body: str,
    secrets: Any = None,
    conn=None,
    full_config: dict[str, Any] | None = None,
    kind: str = "alert",
) -> bool:
    """Queue one email and attempt immediate delivery. Never raises."""
    if not config.get("enabled", False):
        return False
    owns = conn is None
    try:
        if owns:
            conn = db.connect(_db_path(full_config))
        email_id = enqueue(conn, config, subject, body, kind=kind)
        if email_id is None:
            return False
        flush_outbox(config, conn, secrets=secrets)
        return True
    except Exception as exc:  # noqa: BLE001 - notifications never fail the scan
        print(f"Email notifier: could not queue email: {exc!r}")
        return False
    finally:
        if owns and conn is not None:
            conn.close()


# --------------------------------------------------------------------- bounces

def parse_dsn(msg: Message) -> dict[str, Any] | None:
    """Parse an RFC 3464 delivery status notification. Returns None for
    anything that is not a DSN."""
    if msg.get_content_type() != "multipart/report":
        return None
    if str(msg.get_param("report-type") or "").lower() != "delivery-status":
        return None
    result: dict[str, Any] = {"envid": None, "message_id": None, "recipients": []}
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "message/delivery-status":
            payload_blocks = part.get_payload()
            blocks: list[Message]
            if isinstance(payload_blocks, list):
                blocks = [b for b in payload_blocks if isinstance(b, Message)]
            else:
                # Some parsers leave it as text; split into header blocks ourselves.
                raw = str(payload_blocks or "")
                blocks = [HeaderParser().parsestr(b) for b in re.split(r"\r?\n\r?\n", raw) if b.strip()]
            for i, block in enumerate(blocks):
                if i == 0 and block.get("Original-Envelope-Id"):
                    result["envid"] = str(block["Original-Envelope-Id"]).strip()
                if block.get("Action"):
                    result["recipients"].append({
                        "recipient": str(block.get("Final-Recipient") or block.get("Original-Recipient") or "")
                        .split(";", 1)[-1].strip(),
                        "action": str(block["Action"]).strip().lower(),
                        "status": str(block.get("Status") or "").strip(),
                        "diagnostic": " ".join(str(block.get("Diagnostic-Code") or "").split())[:300],
                    })
        elif ctype in ("text/rfc822-headers", "message/rfc822") and not result["message_id"]:
            payload = part.get_payload()
            headers: Message
            if isinstance(payload, list) and payload and isinstance(payload[0], Message):  # message/rfc822
                headers = payload[0]
            else:
                text = part.get_payload(decode=True)
                text = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(payload or "")
                headers = HeaderParser().parsestr(text)
            if headers.get("Message-ID"):
                result["message_id"] = str(headers["Message-ID"]).strip()
            if not result["envid"] and headers.get("X-Guardian-Envid"):
                result["envid"] = str(headers["X-Guardian-Envid"]).strip()
    return result if result["recipients"] else None


def apply_dsn(config: dict[str, Any], conn, dsn: dict[str, Any], now: datetime | None = None) -> str | None:
    """Update the matching outbox row from a parsed DSN. Returns the outcome
    ('bounced' | 'requeued' | 'delayed' | 'ignored') or None if no row matches."""
    row = db.find_email(conn, envid=dsn.get("envid"), message_id=dsn.get("message_id"))
    if row is None:
        return None
    now = now or datetime.now(timezone.utc)
    failed = [r for r in dsn["recipients"] if r["action"] == "failed"]
    delayed = [r for r in dsn["recipients"] if r["action"] == "delayed"]

    def describe(rs: list[dict[str, Any]]) -> str:
        return "; ".join(f"{r['recipient']} {r['status']} {r['diagnostic']}".strip() for r in rs)[:500]

    if failed:
        permanent = [r for r in failed if not r["status"].startswith("4")]
        max_age = timedelta(hours=float(_retry_cfg(config).get("max_age_hours", 24)))
        too_old = now - datetime.fromisoformat(row["created_at"]) >= max_age
        if permanent or too_old:
            db.update_email(conn, row["id"], status="bounced", last_error=f"bounced: {describe(failed)}")
            print(f"Email notifier: '{row['subject']}' bounced: {describe(failed)}")
            return "bounced"
        db.update_email(conn, row["id"], status="queued", last_error=f"transient bounce: {describe(failed)}",
                        next_attempt_at=(now + _backoff(row["attempts"])).isoformat())
        print(f"Email notifier: '{row['subject']}' bounced temporarily; re-queued.")
        return "requeued"
    if delayed:
        if row["status"] == "sent":
            db.update_email(conn, row["id"], status="delayed", last_error=f"delayed: {describe(delayed)}")
        return "delayed"
    return "ignored"


def _default_imap_factory(imap: dict[str, Any]) -> imaplib.IMAP4:
    host = str(imap.get("host") or "")
    port = int(imap.get("port") or 993)
    if str(imap.get("security") or "ssl").lower() == "ssl":
        return imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=30)
    client = imaplib.IMAP4(host, port, timeout=30)
    if str(imap.get("security")).lower() == "starttls":
        client.starttls(ssl_context=ssl.create_default_context())
    return client


def poll_bounces(
    config: dict[str, Any],
    conn,
    secrets: Any = None,
    imap_factory: Callable[[dict[str, Any]], imaplib.IMAP4] | None = None,
    force: bool = False,
) -> dict[str, int]:
    """Read unseen DSNs from the sender mailbox and apply them. Messages that
    are not Guardian DSNs are left untouched (and unread). Never raises."""
    stats = {"checked": 0, "matched": 0, "bounced": 0, "requeued": 0}
    imap = config.get("imap", {}) or {}
    if not (config.get("enabled", False) and imap.get("enabled", False)):
        return stats
    key = f"{imap.get('host')}/{imap.get('username')}"
    interval = float(imap.get("poll_minutes", 5)) * 60
    if not force and time.monotonic() - _last_bounce_poll.get(key, -1e12) < interval:
        return stats
    _last_bounce_poll[key] = time.monotonic()

    smtp = _smtp_cfg(config)
    user = str(imap.get("username") or smtp.get("username") or "")
    password = _resolve(secrets, str(imap.get("password_env") or smtp.get("password_env") or DEFAULT_PASSWORD_ENV))
    try:
        client = (imap_factory or _default_imap_factory)(imap)
    except Exception as exc:  # noqa: BLE001
        print(f"Email notifier: IMAP connect failed: {exc!r}")
        return stats
    try:
        client.login(user, password)
        client.select(str(imap.get("folder") or "INBOX"))
        # DSNs are multipart/report; the search narrows to likely bounces and
        # parse_dsn makes the real decision.
        typ, data = client.search(None, "UNSEEN", "HEADER", "Content-Type", "report")
        ids = [i.decode() for i in (data[0] or b"").split()] if typ == "OK" else []
        for num in ids[-200:]:
            typ, parts = client.fetch(num, "(BODY.PEEK[])")
            raw = next((p[1] for p in parts or [] if isinstance(p, tuple)), None)
            if typ != "OK" or raw is None:
                continue
            stats["checked"] += 1
            dsn = parse_dsn(email.message_from_bytes(raw))
            if dsn is None:
                continue
            outcome = apply_dsn(config, conn, dsn)
            if outcome is None:
                continue  # someone else's bounce; leave it unread
            stats["matched"] += 1
            if outcome in stats:
                stats[outcome] += 1
            client.store(num, "+FLAGS", "\\Seen")
            processed = imap.get("processed_folder")
            if processed:
                if client.copy(num, str(processed))[0] == "OK":
                    client.store(num, "+FLAGS", "\\Deleted")
        if imap.get("processed_folder"):
            client.expunge()
    except Exception as exc:  # noqa: BLE001
        print(f"Email notifier: bounce poll failed: {exc!r}")
    finally:
        try:
            client.logout()
        except Exception:  # nosec B110
            pass
    return stats


# --------------------------------------------------------------------- health + loop

def delivery_checks(config: dict[str, Any], conn, now: datetime | None = None) -> list[HealthCheck]:
    """One `email_delivery` check describing the alert path itself."""
    if not config.get("enabled", False):
        return []
    now = now or datetime.now(timezone.utc)
    window = (now - timedelta(hours=float(_retry_cfg(config).get("problem_window_hours", 24)))).isoformat()
    stale = timedelta(minutes=float(_retry_cfg(config).get("stale_minutes", 15)))

    broken = db.list_emails(conn, statuses=("failed", "bounced"), since=window)
    queued = db.list_emails(conn, statuses=("queued",))
    stuck = [r for r in queued if now - datetime.fromisoformat(r["created_at"]) > stale]
    delayed = db.list_emails(conn, statuses=("delayed",), since=window)

    def brief(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [{"id": r["id"], "subject": r["subject"], "status": r["status"], "attempts": r["attempts"],
                 "created_at": r["created_at"], "last_error": r["last_error"]} for r in rows[:5]]

    evidence = {"queued": len(queued), "stuck": len(stuck), "failed_or_bounced_24h": len(broken),
                "delayed_24h": len(delayed), "recent_problems": brief(broken + stuck + delayed)}
    status: HealthStatus
    if broken:
        status, summary = "critical", (f"{len(broken)} alert email(s) failed or bounced recently; "
                                       f"last: {broken[0]['last_error'][:160]}")
        action = ("Check the SMTP account, the recipient address, and the bounce in the sender mailbox. "
                  "Acknowledge this check once fixed, or it clears when the window passes.")
    elif stuck:
        status, summary = "warning", (f"{len(stuck)} alert email(s) waiting longer than "
                                      f"{int(stale.total_seconds() // 60)} min; last error: "
                                      f"{stuck[0]['last_error'][:160]}")
        action = "The SMTP server is unreachable or refusing logins; Guardian keeps retrying."
    elif delayed:
        status, summary = "warning", f"{len(delayed)} alert email(s) reported delayed by the mail server."
        action = "The receiving server is deferring mail; it is usually transient."
    else:
        status, summary, action = "ok", f"Alert email path healthy ({len(queued)} queued).", "No action required."
    return [HealthCheck("email_delivery", "Email alert delivery", status, summary, evidence, action,
                        group="Notifications")]


def run_maintenance(full_config: dict[str, Any], conn=None, secrets: Any = None) -> None:
    """Called by the scan loop about once a minute: retry due emails, poll for
    bounces (rate-limited), and prune old rows. Never raises."""
    config = (full_config.get("notifications", {}) or {}).get("email", {}) or {}
    if not config.get("enabled", False):
        return
    owns = conn is None
    try:
        if owns:
            conn = db.connect(_db_path(full_config))
        if secrets is None:
            from homelab_guardian.secrets import build_store

            secrets = build_store(full_config.get("secrets", {}))
        flush_outbox(config, conn, secrets=secrets)
        poll_bounces(config, conn, secrets=secrets)
        db.prune_emails(conn)
    except Exception as exc:  # noqa: BLE001
        print(f"Email notifier: maintenance failed: {exc!r}")
    finally:
        if owns and conn is not None:
            conn.close()
