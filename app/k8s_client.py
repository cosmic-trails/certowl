import base64
import logging

from kubernetes import client, config
from kubernetes.config.config_exception import ConfigException

from app.certs import badge, parse_certificate

log = logging.getLogger("certowl")

TLS_SELECTOR = "type=kubernetes.io/tls"


def load_kube_config():
    try:
        config.load_incluster_config()
    except ConfigException:
        config.load_kube_config()


def list_tls_secrets(namespaces=None):
    v1 = client.CoreV1Api()
    if not namespaces:
        return v1.list_secret_for_all_namespaces(field_selector=TLS_SELECTOR).items
    secrets = []
    for ns in namespaces:
        secrets += v1.list_namespaced_secret(ns, field_selector=TLS_SELECTOR).items
    return secrets


def extract_certs(secrets):
    results = []
    for s in secrets:
        where = f"{s.metadata.namespace}/{s.metadata.name}"
        crt_b64 = (s.data or {}).get("tls.crt")
        if not crt_b64:
            log.warning("%s has no tls.crt, skipping", where)
            continue
        try:
            info = parse_certificate(base64.b64decode(crt_b64))
        except ValueError as exc:
            log.warning("%s: cannot parse certificate (%s), skipping", where, exc)
            continue
        results.append((s.metadata.namespace, s.metadata.name, info))
    return results


def extract_problems(secrets):
    problems = []
    for s in secrets:
        where = f"{s.metadata.namespace}/{s.metadata.name}"
        crt_b64 = (s.data or {}).get("tls.crt")
        if not crt_b64:
            log.warning("%s has no tls.crt", where)
            problems.append({
                "namespace": s.metadata.namespace,
                "name": s.metadata.name,
                "problem": "Missing tls.crt",
                "detail": "Secret does not contain a tls.crt entry",
            })
            continue
        try:
            parse_certificate(base64.b64decode(crt_b64))
        except ValueError as exc:
            log.warning("%s: cannot parse certificate (%s)", where, exc)
            problems.append({
                "namespace": s.metadata.namespace,
                "name": s.metadata.name,
                "problem": "Cannot parse certificate",
                "detail": f"tls.crt is not a valid PEM certificate: {exc}",
            })
    return problems


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    load_kube_config()
    for ns, name, info in extract_certs(list_tls_secrets()):
        print(f"{ns:16} {name:60} {info.days_left:5} {badge(info.days_left):7} {info.fingerprint[:12]}")