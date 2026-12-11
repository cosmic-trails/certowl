import json
import logging
import os
import smtplib
import urllib.error
import urllib.request
from email.mime.text import MIMEText

log = logging.getLogger("certowl.alerts")


def get_alert_config():
    return {
        "slack_webhook_url": os.getenv("SLACK_WEBHOOK_URL", "").strip(),
        "smtp_host": os.getenv("SMTP_HOST", "").strip(),
        "smtp_port": int(os.getenv("SMTP_PORT", "587")),
        "smtp_user": os.getenv("SMTP_USER", "").strip(),
        "smtp_password": os.getenv("SMTP_PASSWORD", "").strip(),
        "email_from": os.getenv("ALERT_EMAIL_FROM", "certowl@cluster.local").strip(),
        "email_to": [
            e.strip()
            for e in os.getenv("ALERT_EMAIL_TO", "").split(",")
            if e.strip()
        ],
        "check_minutes": int(os.getenv("ALERT_CHECK_MINUTES", "60")),
    }


def format_cert_alert(namespace, secret_name, common_name, days_left, not_after, badge_status):
    severity = "CRITICAL / EXPIRED" if badge_status == "red" else "WARNING - EXPIRING SOON"
    time_str = "EXPIRED" if days_left < 0 else f"{days_left} days left"
    return (
        f"🦉 CertOwl Alert: [{severity}]\n"
        f"Namespace: {namespace}\n"
        f"Secret: {secret_name}\n"
        f"Common Name: {common_name}\n"
        f"Expiry Date: {not_after}\n"
        f"Status: {time_str}\n"
    )


def send_slack_alert(text, webhook_url=None):
    url = webhook_url or get_alert_config()["slack_webhook_url"]
    if not url:
        return False, "Slack webhook URL not configured"
    
    payload = json.dumps({"text": text}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            if resp.status in (200, 204):
                return True, "Slack alert delivered"
            return False, f"Slack returned status {resp.status}"
    except Exception as exc:
        log.warning("Failed to send Slack alert: %s", exc)
        return False, str(exc)


def send_email_alert(subject, body, cfg=None):
    c = cfg or get_alert_config()
    if not c["smtp_host"] or not c["email_to"]:
        return False, "SMTP host or recipient email not configured"
    
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = c["email_from"]
    msg["To"] = ", ".join(c["email_to"])

    try:
        with smtplib.SMTP(c["smtp_host"], c["smtp_port"], timeout=10) as server:
            if c["smtp_port"] == 587:
                server.starttls()
            if c["smtp_user"] and c["smtp_password"]:
                server.login(c["smtp_user"], c["smtp_password"])
            server.send_message(msg)
        return True, "Email alert delivered"
    except Exception as exc:
        log.warning("Failed to send email alert: %s", exc)
        return False, str(exc)


class AlertManager:
    def __init__(self):
        # Maps cert fingerprint -> last notified badge ("yellow" / "red")
        self.notified_state = {}

    def check_and_notify(self, cert_rows):
        """Inspects certificates and triggers alerts for new yellow/red states."""
        alerts_sent = 0
        cfg = get_alert_config()
        has_slack = bool(cfg["slack_webhook_url"])
        has_email = bool(cfg["smtp_host"] and cfg["email_to"])

        if not (has_slack or has_email):
            return 0

        for c in cert_rows:
            fp = c.get("fingerprint")
            badge_status = c.get("badge")
            if badge_status not in ("yellow", "red"):
                # Reset if certificate became healthy
                self.notified_state.pop(fp, None)
                continue

            last_state = self.notified_state.get(fp)
            if last_state != badge_status:
                text = format_cert_alert(
                    c.get("namespace"),
                    c.get("name"),
                    c.get("common_name"),
                    c.get("days_left"),
                    c.get("not_after"),
                    badge_status,
                )
                if has_slack:
                    send_slack_alert(text)
                if has_email:
                    subj = f"🦉 CertOwl Alert: {c.get('namespace')}/{c.get('name')} {badge_status.upper()}"
                    send_email_alert(subj, text)
                
                self.notified_state[fp] = badge_status
                alerts_sent += 1

        return alerts_sent

    def send_test_alert(self):
        """Sends an explicit test alert to configured channels."""
        test_msg = (
            "🦉 CertOwl Test Alert\n"
            "This is a test notification from CertOwl.\n"
            "Alert channels are functioning properly."
        )
        slack_ok, slack_msg = send_slack_alert(test_msg)
        email_ok, email_msg = send_email_alert("🦉 CertOwl: Test Alert", test_msg)
        return {
            "slack": {"success": slack_ok, "message": slack_msg},
            "email": {"success": email_ok, "message": email_msg},
        }


alert_manager = AlertManager()
