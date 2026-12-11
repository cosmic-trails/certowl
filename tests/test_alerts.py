import json
from unittest.mock import MagicMock, patch

import pytest

from app.alerts import (
    AlertManager,
    format_cert_alert,
    send_email_alert,
    send_slack_alert,
)


def test_format_cert_alert_warning():
    msg = format_cert_alert("prod", "web-tls", "example.com", 15, "2026-12-26", "yellow")
    assert "WARNING - EXPIRING SOON" in msg
    assert "Namespace: prod" in msg
    assert "Secret: web-tls" in msg
    assert "Common Name: example.com" in msg
    assert "15 days left" in msg


def test_format_cert_alert_expired():
    msg = format_cert_alert("prod", "web-tls", "example.com", -2, "2026-12-09", "red")
    assert "CRITICAL / EXPIRED" in msg
    assert "Status: EXPIRED" in msg


@patch("urllib.request.urlopen")
def test_send_slack_alert_success(mock_urlopen):
    mock_resp = MagicMock()
    mock_resp.status = 200
    mock_urlopen.return_value.__enter__.return_value = mock_resp

    ok, msg = send_slack_alert("Hello", webhook_url="https://hooks.slack.com/services/dummy")
    assert ok is True
    assert "delivered" in msg


def test_send_slack_alert_unconfigured():
    ok, msg = send_slack_alert("Hello", webhook_url="")
    assert ok is False
    assert "not configured" in msg


@patch("smtplib.SMTP")
def test_send_email_alert_success(mock_smtp):
    mock_server = MagicMock()
    mock_smtp.return_value.__enter__.return_value = mock_server

    cfg = {
        "smtp_host": "smtp.example.com",
        "smtp_port": 587,
        "smtp_user": "user",
        "smtp_password": "pw",
        "email_from": "certowl@example.com",
        "email_to": ["admin@example.com"],
    }
    ok, msg = send_email_alert("Test Subject", "Test Body", cfg=cfg)
    assert ok is True
    assert "delivered" in msg
    mock_server.starttls.assert_called_once()
    mock_server.login.assert_called_once_with("user", "pw")
    mock_server.send_message.assert_called_once()


def test_send_email_alert_unconfigured():
    cfg = {
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_password": "",
        "email_from": "",
        "email_to": [],
    }
    ok, msg = send_email_alert("Test", "Body", cfg=cfg)
    assert ok is False
    assert "not configured" in msg


@patch("app.alerts.get_alert_config")
@patch("app.alerts.send_slack_alert")
def test_alert_manager_deduplication(mock_slack, mock_cfg):
    mock_cfg.return_value = {
        "slack_webhook_url": "https://hooks.slack.com/dummy",
        "smtp_host": "",
        "smtp_port": 587,
        "smtp_user": "",
        "smtp_password": "",
        "email_from": "",
        "email_to": [],
        "check_minutes": 60,
    }
    mock_slack.return_value = (True, "ok")

    mgr = AlertManager()
    certs = [
        {"fingerprint": "fp1", "namespace": "prod", "name": "c1", "common_name": "c1.com", "days_left": 10, "not_after": "2026-12-21", "badge": "yellow"},
        {"fingerprint": "fp2", "namespace": "prod", "name": "c2", "common_name": "c2.com", "days_left": 50, "not_after": "2027-01-30", "badge": "green"},
    ]

    # First run: should alert on fp1 (yellow)
    sent = mgr.check_and_notify(certs)
    assert sent == 1
    assert mock_slack.call_count == 1

    # Second run with same state: should NOT alert again
    sent2 = mgr.check_and_notify(certs)
    assert sent2 == 0
    assert mock_slack.call_count == 1

    # Third run where fp1 escalates to red: should alert
    certs[0]["badge"] = "red"
    certs[0]["days_left"] = 3
    sent3 = mgr.check_and_notify(certs)
    assert sent3 == 1
    assert mock_slack.call_count == 2
