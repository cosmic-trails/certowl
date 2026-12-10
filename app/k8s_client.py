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


def list_ingresses(namespaces=None):
    net_v1 = client.NetworkingV1Api()
    if not namespaces:
        return net_v1.list_ingress_for_all_namespaces().items
    ingresses = []
    for ns in namespaces:
        ingresses += net_v1.list_namespaced_ingress(ns).items
    return ingresses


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


def extract_domain_bindings(secrets, ingresses):
    usage = {}
    for ing in ingresses:
        ns = ing.metadata.namespace
        ing_name = ing.metadata.name
        tls_list = (ing.spec and ing.spec.tls) or []
        for tls in tls_list:
            sec_name = tls.secret_name
            if not sec_name:
                continue
            key = (ns, sec_name)
            if key not in usage:
                usage[key] = {"hosts": set(), "ingresses": set()}
            usage[key]["ingresses"].add(ing_name)
            for h in (tls.hosts or []):
                usage[key]["hosts"].add(h)

    bindings = []
    for s in secrets:
        ns = s.metadata.namespace
        name = s.metadata.name
        key = (ns, name)
        info = usage.get(key)
        hosts = sorted(list(info["hosts"])) if info else []
        ing_names = sorted(list(info["ingresses"])) if info else []
        bindings.append({
            "namespace": ns,
            "secret_name": name,
            "hosts": hosts,
            "ingresses": ing_names,
            "used": len(ing_names) > 0,
        })
    return bindings


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    load_kube_config()
    for ns, name, info in extract_certs(list_tls_secrets()):
        print(f"{ns:16} {name:60} {info.days_left:5} {badge(info.days_left):7} {info.fingerprint[:12]}")