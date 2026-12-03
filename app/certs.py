from dataclasses import dataclass
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes   # add next to the other imports
from cryptography import x509
from cryptography.x509.oid import NameOID


@dataclass
class CertInfo:
    common_name: str
    issuer: str
    not_before: datetime
    not_after: datetime
    days_left: int
    fingerprint: str 


def parse_certificate(pem_data: bytes) -> CertInfo:
    cert = x509.load_pem_x509_certificate(pem_data)

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = cn_attrs[0].value if cn_attrs else "(no CN)"

    not_after = cert.not_valid_after_utc
    days_left = (not_after - datetime.now(timezone.utc)).days

    return CertInfo(
        common_name=common_name,
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc,
        not_after=not_after,
        days_left=days_left,
        fingerprint=cert.fingerprint(hashes.SHA256()).hex(), 
    )


def badge(days_left: int, warn_days: int = 30, critical_days: int = 7) -> str:
    if days_left < critical_days:
        return "red"
    if days_left <= warn_days:
        return "yellow"
    return "green"