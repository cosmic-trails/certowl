import base64
import datetime
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.certs import badge, parse_certificate
from app.k8s_client import extract_certs, extract_domain_bindings, extract_problems
from app.main import get_client_ip


def make_cert_pem(cn, days_valid):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]) if cn else x509.Name([])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=365))
        .not_valid_after(now + datetime.timedelta(days=days_valid))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


@pytest.mark.parametrize(
    "days, expected",
    [(-5, "red"), (0, "red"), (6, "red"), (7, "yellow"), (30, "yellow"), (31, "green"), (365, "green")],
)
def test_badge_boundaries(days, expected):
    assert badge(days) == expected


def test_parse_valid_cert():
    info = parse_certificate(make_cert_pem("demo.example.com", 15))
    assert info.common_name == "demo.example.com"
    assert info.days_left in (14, 15)


def test_expired_cert_is_red():
    info = parse_certificate(make_cert_pem("old.example.com", -3))
    assert info.days_left < 0
    assert badge(info.days_left) == "red"


def test_cert_without_cn():
    info = parse_certificate(make_cert_pem(None, 90))
    assert info.common_name == "(no CN)"


def test_garbage_input_raises():
    with pytest.raises(ValueError):
        parse_certificate(b"this is not a certificate")

def test_not_before_is_in_the_past():
    info = parse_certificate(make_cert_pem("demo.example.com", 15))
    assert info.not_before < info.not_after
    assert 364 <= (datetime.datetime.now(datetime.timezone.utc) - info.not_before).days <= 365


def make_mock_secret(namespace, name, data):
    return SimpleNamespace(
        metadata=SimpleNamespace(namespace=namespace, name=name),
        data=data,
    )


def test_extract_problems_finds_missing_tls_crt_and_unparseable_cert():
    valid_pem = make_cert_pem("test.com", 30)
    valid_b64 = base64.b64encode(valid_pem).decode("utf-8")
    invalid_b64 = base64.b64encode(b"-----FAKECERT-----").decode("utf-8")

    secrets = [
        make_mock_secret("app", "valid-cert", {"tls.crt": valid_b64}),
        make_mock_secret("app", "no-crt", {}),
        make_mock_secret("app", "broken-cert", {"tls.crt": invalid_b64}),
    ]

    problems = extract_problems(secrets)
    assert len(problems) == 2
    assert problems[0]["name"] == "no-crt"
    assert problems[0]["problem"] == "Missing tls.crt"
    assert problems[1]["name"] == "broken-cert"
    assert problems[1]["problem"] == "Cannot parse certificate"

    certs = extract_certs(secrets)
    assert len(certs) == 1
    assert certs[0][1] == "valid-cert"


def make_mock_ingress(namespace, name, tls_list):
    return SimpleNamespace(
        metadata=SimpleNamespace(namespace=namespace, name=name),
        spec=SimpleNamespace(
            tls=[
                SimpleNamespace(
                    hosts=t.get("hosts", []),
                    secret_name=t.get("secret_name"),
                )
                for t in tls_list
            ]
        ),
    )


def test_extract_domain_bindings():
    secrets = [
        make_mock_secret("prod", "web-tls", {}),
        make_mock_secret("prod", "unused-tls", {}),
        make_mock_secret("staging", "api-tls", {}),
    ]
    ingresses = [
        make_mock_ingress("prod", "web-ingress", [{"secret_name": "web-tls", "hosts": ["example.com", "www.example.com"]}]),
        make_mock_ingress("prod", "web-ingress-alt", [{"secret_name": "web-tls", "hosts": ["alt.example.com"]}]),
        make_mock_ingress("staging", "api-ingress", [{"secret_name": "api-tls", "hosts": ["api.example.com"]}]),
    ]

    bindings = extract_domain_bindings(secrets, ingresses)
    assert len(bindings) == 3

    web_binding = next(b for b in bindings if b["secret_name"] == "web-tls")
    assert web_binding["used"] is True
    assert web_binding["hosts"] == ["alt.example.com", "example.com", "www.example.com"]
    assert web_binding["ingresses"] == ["web-ingress", "web-ingress-alt"]

    unused_binding = next(b for b in bindings if b["secret_name"] == "unused-tls")
    assert unused_binding["used"] is False
    assert unused_binding["hosts"] == []
    assert unused_binding["ingresses"] == []


def test_get_client_ip_forwarded_for():
    req = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.195, 70.41.3.18"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    assert get_client_ip(req) == "203.0.113.195"


def test_get_client_ip_real_ip():
    req = SimpleNamespace(
        headers={"x-real-ip": "198.51.100.1"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    assert get_client_ip(req) == "198.51.100.1"


def test_get_client_ip_direct_client():
    req = SimpleNamespace(
        headers={},
        client=SimpleNamespace(host="192.168.1.50"),
    )
    assert get_client_ip(req) == "192.168.1.50"


def test_get_client_ip_unknown():
    req = SimpleNamespace(
        headers={},
        client=None,
    )
    assert get_client_ip(req) == "unknown"