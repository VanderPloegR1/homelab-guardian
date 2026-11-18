from __future__ import annotations

import email
import smtplib
from datetime import datetime, timedelta, timezone

from homelab_guardian import db
from homelab_guardian.alerting import AlertEvents
from homelab_guardian.models import HealthCheck
from homelab_guardian.notifications import email_notifier as en

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)


def _cfg(**over):
    cfg = {
        "enabled": True,
        "send_on": "changes",
        "to": ["me@example.com"],
        "from": "Homelab Guardian <guardian@example.com>",
        "smtp": {"host": "smtp.example.com", "username": "guardian@example.com", "password_env": "PW"},
        "retry": {"max_age_hours": 24, "stale_minutes": 15},
        "imap": {"enabled": True, "host": "imap.example.com", "poll_minutes": 5},
    }
    cfg.update(over)
    return cfg


class FakeSMTP:
    """Records submissions; `fail` is an exception to raise from send_message."""

    def __init__(self, fail=None, dsn=True):
        self.fail, self.dsn, self.sent, self.logins = fail, dsn, [], []

    def login(self, user, pw):
        self.logins.append((user, pw))

    def ehlo_or_helo_if_needed(self):
        pass

    def has_extn(self, name):
        return self.dsn and name == "dsn"

    def send_message(self, msg, from_addr=None, to_addrs=None, mail_options=(), rcpt_options=()):
        if self.fail:
            raise self.fail
        self.sent.append({"msg": msg, "from": from_addr, "to": to_addrs,
                          "mail_options": list(mail_options), "rcpt_options": list(rcpt_options)})
        return {}

    def quit(self):
        pass


def _conn(tmp_path):
    return db.connect(str(tmp_path / "g.sqlite"))


def _queue(conn, cfg, subject="[Guardian] CRITICAL x1: Jellyfin", created=NOW):
    return db.enqueue_email(conn, subject, "body", cfg["to"], "guardian-1-abc", now=created)


def _event(name="Jellyfin", status="critical"):
    return {"id": name.lower(), "name": name, "previous_status": "ok", "current_status": status,
            "summary": f"{name} is down", "scans_observed": 2}


# --------------------------------------------------------------- send + retry

def test_flush_sends_with_dsn_options(tmp_path):
    conn, cfg, smtp = _conn(tmp_path), _cfg(), FakeSMTP()
    eid = _queue(conn, cfg)
    stats = en.flush_outbox(cfg, conn, secrets={"PW": "pw"}, now=NOW, smtp_factory=lambda s: smtp)
    assert stats == {"sent": 1, "retry": 0, "failed": 0}
    row = db.get_email(conn, eid)
    assert row["status"] == "sent" and row["message_id"]
    sub = smtp.sent[0]
    assert sub["from"] == "guardian@example.com"
    assert "ENVID=guardian-1-abc" in sub["mail_options"] and "RET=HDRS" in sub["mail_options"]
    assert sub["rcpt_options"] == ["NOTIFY=FAILURE,DELAY"]
    assert sub["msg"]["X-Priority"] == "1"
    assert smtp.logins == [("guardian@example.com", "pw")]


def test_no_dsn_extension_sends_plain(tmp_path):
    conn, cfg, smtp = _conn(tmp_path), _cfg(), FakeSMTP(dsn=False)
    _queue(conn, cfg)
    en.flush_outbox(cfg, conn, now=NOW, smtp_factory=lambda s: smtp)
    assert smtp.sent[0]["mail_options"] == [] and smtp.sent[0]["rcpt_options"] == []


def test_connection_failure_keeps_queued_with_backoff_then_sends(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)

    def down(_):
        raise ConnectionRefusedError(111, "refused")

    stats = en.flush_outbox(cfg, conn, now=NOW, smtp_factory=down)
    row = db.get_email(conn, eid)
    assert stats["retry"] == 1 and row["status"] == "queued" and row["attempts"] == 1
    assert datetime.fromisoformat(row["next_attempt_at"]) == NOW + timedelta(minutes=1)
    # Not due yet: nothing happens.
    smtp = FakeSMTP()
    en.flush_outbox(cfg, conn, now=NOW + timedelta(seconds=30), smtp_factory=lambda s: smtp)
    assert smtp.sent == []
    en.flush_outbox(cfg, conn, now=NOW + timedelta(minutes=2), smtp_factory=lambda s: smtp)
    assert db.get_email(conn, eid)["status"] == "sent"


def test_backoff_grows():
    assert [en._backoff(n).total_seconds() / 60 for n in (1, 2, 3, 7, 50)] == [1, 2, 5, 60, 60]


def test_permanent_rejection_fails_without_retry(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)
    smtp = FakeSMTP(fail=smtplib.SMTPRecipientsRefused({"me@example.com": (550, b"no such user")}))
    stats = en.flush_outbox(cfg, conn, now=NOW, smtp_factory=lambda s: smtp)
    row = db.get_email(conn, eid)
    assert stats["failed"] == 1 and row["status"] == "failed" and "rejected" in row["last_error"]


def test_temporary_rejection_retries(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)
    smtp = FakeSMTP(fail=smtplib.SMTPRecipientsRefused({"me@example.com": (451, b"try later")}))
    en.flush_outbox(cfg, conn, now=NOW, smtp_factory=lambda s: smtp)
    assert db.get_email(conn, eid)["status"] == "queued"


def test_gives_up_after_max_age(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg, created=NOW - timedelta(hours=25))

    def down(_):
        raise OSError("unreachable")

    en.flush_outbox(cfg, conn, now=NOW, smtp_factory=down)
    row = db.get_email(conn, eid)
    assert row["status"] == "failed" and "gave up" in row["last_error"]


def test_late_retry_is_labelled(tmp_path):
    conn, cfg, smtp = _conn(tmp_path), _cfg(), FakeSMTP()
    _queue(conn, cfg, created=NOW - timedelta(minutes=45))
    en.flush_outbox(cfg, conn, now=NOW, smtp_factory=lambda s: smtp)
    assert smtp.sent[0]["msg"]["Subject"].startswith("[delayed from ")


def test_disabled_does_nothing(tmp_path):
    conn = _conn(tmp_path)
    assert en.flush_outbox({"enabled": False}, conn) == {"sent": 0, "retry": 0, "failed": 0}
    assert en.notify({"enabled": False}, [], AlertEvents(confirmed=[_event()]), 1) is False


def test_notify_respects_send_on_and_queues(tmp_path, monkeypatch):
    conn, cfg = _conn(tmp_path), _cfg(send_on="problems")
    monkeypatch.setattr(en, "flush_outbox", lambda *a, **k: None)
    assert en.notify(cfg, [], AlertEvents(recovered=[_event(status="ok")]), 1, conn=conn) is False
    checks = [HealthCheck("jellyfin", "Jellyfin", "critical", "Jellyfin is down", {"restart_count": 9},
                          "Inspect logs.")]
    assert en.notify(cfg, checks, AlertEvents(confirmed=[_event()]), 7, conn=conn) is True
    row = db.list_emails(conn)[0]
    assert row["subject"] == "[Guardian] CRITICAL x1: Jellyfin"
    assert "suggested: Inspect logs." in row["body"] and '"restart_count": 9' in row["body"]


# --------------------------------------------------------------- bounces

def _dsn(envid="guardian-1-abc", action="failed", status="5.1.1", message_id="<x@example.com>"):
    raw = f"""From: MAILER-DAEMON@mail.example.com
To: guardian@example.com
Subject: Undelivered Mail Returned to Sender
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="B"

--B
Content-Type: text/plain

This is the mail system. Your message could not be delivered.

--B
Content-Type: message/delivery-status

Reporting-MTA: dns; mail.example.com
Original-Envelope-Id: {envid}
Arrival-Date: Wed, 18 Nov 2026 07:00:00 -0500

Final-Recipient: rfc822; me@example.com
Original-Recipient: rfc822;me@example.com
Action: {action}
Status: {status}
Diagnostic-Code: smtp; 550 5.1.1 <me@example.com>: Recipient address
    rejected: User unknown

--B
Content-Type: text/rfc822-headers

From: guardian@example.com
Subject: [Guardian] CRITICAL x1: Jellyfin
Message-ID: {message_id}

--B--
"""
    return raw.encode()


def test_parse_dsn_postfix_style():
    dsn = en.parse_dsn(email.message_from_bytes(_dsn()))
    assert dsn["envid"] == "guardian-1-abc"
    assert dsn["message_id"] == "<x@example.com>"
    r = dsn["recipients"][0]
    assert (r["recipient"], r["action"], r["status"]) == ("me@example.com", "failed", "5.1.1")
    assert "User unknown" in r["diagnostic"]


def test_parse_dsn_ignores_normal_mail():
    msg = email.message_from_string("Subject: hi\n\nhello")
    assert en.parse_dsn(msg) is None


def test_permanent_bounce_marks_bounced_and_check_goes_critical(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)
    db.update_email(conn, eid, status="sent")
    assert en.apply_dsn(cfg, conn, en.parse_dsn(email.message_from_bytes(_dsn()))) == "bounced"
    assert db.get_email(conn, eid)["status"] == "bounced"
    [check] = en.delivery_checks(cfg, conn)
    assert check.id == "email_delivery" and check.status == "critical" and "User unknown" in check.summary


def test_transient_bounce_requeues(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg, created=datetime.now(timezone.utc))
    db.update_email(conn, eid, status="sent", attempts=1)
    dsn = en.parse_dsn(email.message_from_bytes(_dsn(status="4.4.7")))
    assert en.apply_dsn(cfg, conn, dsn) == "requeued"
    assert db.get_email(conn, eid)["status"] == "queued"


def test_delayed_dsn_marks_delayed_and_warns(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)
    db.update_email(conn, eid, status="sent")
    dsn = en.parse_dsn(email.message_from_bytes(_dsn(action="delayed", status="4.4.1")))
    assert en.apply_dsn(cfg, conn, dsn) == "delayed"
    assert en.delivery_checks(cfg, conn)[0].status == "warning"


def test_match_by_message_id_when_envid_missing(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)
    db.update_email(conn, eid, status="sent", message_id="<x@example.com>")
    dsn = en.parse_dsn(email.message_from_bytes(_dsn(envid="")))
    assert en.apply_dsn(cfg, conn, dsn) == "bounced"


class FakeIMAP:
    def __init__(self, messages):
        self.messages = messages  # {b"1": raw_bytes}
        self.flags: dict[str, list[str]] = {}

    def login(self, u, p):
        pass

    def select(self, folder):
        return "OK", [b"1"]

    def search(self, charset, *criteria):
        return "OK", [b" ".join(self.messages)]

    def fetch(self, num, what):
        return "OK", [(b"1 (BODY[] {n}", self.messages[num.encode()]), b")"]

    def store(self, num, op, flag):
        self.flags.setdefault(num, []).append(flag)
        return "OK", []

    def copy(self, num, folder):
        return "OK", []

    def expunge(self):
        pass

    def logout(self):
        pass


def test_poll_bounces_applies_ours_and_leaves_others_unread(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)
    db.update_email(conn, eid, status="sent")
    imap = FakeIMAP({b"1": _dsn(), b"2": _dsn(envid="someone-else", message_id="<other@x>")})
    stats = en.poll_bounces(cfg, conn, imap_factory=lambda c: imap, force=True)
    assert stats["matched"] == 1 and stats["bounced"] == 1
    assert imap.flags == {"1": ["\\Seen"]}
    assert db.get_email(conn, eid)["status"] == "bounced"


def test_poll_bounces_is_rate_limited(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg(imap={"enabled": True, "host": "rate-limit-test", "poll_minutes": 5})
    calls = []
    en.poll_bounces(cfg, conn, imap_factory=lambda c: calls.append(1) or FakeIMAP({}))
    en.poll_bounces(cfg, conn, imap_factory=lambda c: calls.append(1) or FakeIMAP({}))
    assert len(calls) == 1


# --------------------------------------------------------------- health + housekeeping

def test_stuck_queue_warns(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg, created=datetime.now(timezone.utc) - timedelta(minutes=30))
    db.update_email(conn, eid, last_error="SMTP connect/login failed")
    [check] = en.delivery_checks(cfg, conn)
    assert check.status == "warning" and "SMTP connect" in check.summary


def test_healthy_path_is_ok(tmp_path):
    [check] = en.delivery_checks(_cfg(), _conn(tmp_path))
    assert check.status == "ok" and check.group == "Notifications"


def test_prune_keeps_recent(tmp_path):
    conn, cfg = _conn(tmp_path), _cfg()
    eid = _queue(conn, cfg)
    db.update_email(conn, eid, status="sent")
    assert db.prune_emails(conn) == 0
    assert db.prune_emails(conn, now=datetime.now(timezone.utc) + timedelta(days=8)) == 1


def test_html_to_text():
    assert en.html_to_text("<b>a &amp; b</b>") == "a & b"


# --------------------------------------------------------------- main.py wiring

def test_direct_mode_dispatch_queues_email(tmp_path, monkeypatch):
    from homelab_guardian import main

    conn = _conn(tmp_path)
    monkeypatch.setattr(en, "flush_outbox", lambda *a, **k: None)
    config = {"notifications": {"mode": "direct", "email": _cfg()}}
    checks = [HealthCheck("jellyfin", "Jellyfin", "critical", "down")]
    main._dispatch_notifications(config, checks, AlertEvents(confirmed=[_event()]), 3, None, conn=conn)
    assert [r["subject"] for r in db.list_emails(conn)] == ["[Guardian] CRITICAL x1: Jellyfin"]


def test_overdue_fallback_clears_when_email_queued(tmp_path, monkeypatch):
    from homelab_guardian import main

    conn = _conn(tmp_path)
    monkeypatch.setattr(en, "flush_outbox", lambda *a, **k: None)
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    db.record_pending_alert(conn, "jellyfin", "critical", "down", past)
    config = {"app": {"database_path": str(tmp_path / "g.sqlite")},
              "notifications": {"mode": "agent", "agent": {"critical_fallback": True},
                                "telegram": {"enabled": False}, "email": _cfg()}}
    main._fire_overdue_alerts(config, conn)
    assert db.list_pending_alerts(conn) == []
    [row] = db.list_emails(conn)
    assert "not acknowledged" in row["subject"] and "<b>" not in row["body"]
