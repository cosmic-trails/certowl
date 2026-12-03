import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.certs import badge, parse_certificate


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