import asyncio
import logging
import os
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from kubernetes import client
from kubernetes.client.rest import ApiException

from app.alerts import alert_manager, get_alert_config
from app.certs import badge
from app.k8s_client import (
    TLS_SELECTOR,
    extract_certs,
    extract_domain_bindings,
    extract_problems,
    list_ingresses,
    list_tls_secrets,
    load_kube_config,
)

log = logging.getLogger("certowl")

WARN_DAYS = int(os.getenv("EXPIRY_WARNING_DAYS", "30"))
CRITICAL_DAYS = int(os.getenv("EXPIRY_CRITICAL_DAYS", "7"))
NAMESPACES = [n.strip() for n in os.getenv("WATCH_NAMESPACES", "").split(",") if n.strip()]

app = FastAPI(title="CertOwl")


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.perf_counter()
    ip = get_client_ip(request)
    try:
        response = await call_next(request)
        duration_ms = (time.perf_counter() - start) * 1000
        log.info(
            "[access] ip=%s method=%s path=%s status=%d duration=%.2fms",
            ip,
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
        )
        return response
    except Exception as exc:
        duration_ms = (time.perf_counter() - start) * 1000
        log.exception(
            "[error] ip=%s method=%s path=%s failed duration=%.2fms error=%s",
            ip,
            request.method,
            request.url.path,
            duration_ms,
            exc,
        )
        raise


async def periodic_cert_check():
    cfg = get_alert_config()
    interval_sec = max(60, cfg["check_minutes"] * 60)
    while True:
        try:
            certs = api_certs()
            count = alert_manager.check_and_notify(certs)
            if count > 0:
                log.info("Sent %d certificate expiry alerts", count)
        except Exception as exc:
            log.warning("Periodic certificate alert check failed: %s", exc)
        await asyncio.sleep(interval_sec)


@app.on_event("startup")
def startup():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    load_kube_config()
    try:
        asyncio.create_task(periodic_cert_check())
    except RuntimeError:
        pass


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/readyz")
def readyz():
    try:
        client.CoreV1Api().list_secret_for_all_namespaces(field_selector=TLS_SELECTOR, limit=1)
    except Exception:
        log.exception("readiness check failed")
        raise HTTPException(status_code=503, detail="cannot reach the Kubernetes API")
    return {"status": "ready"}


@app.get("/api/certs")
def api_certs():
    try:
        rows = extract_certs(list_tls_secrets(NAMESPACES))
    except ApiException as exc:
        raise HTTPException(status_code=502, detail=f"Kubernetes API error {exc.status}")
    rows.sort(key=lambda r: r[2].days_left)
    return [
        {
            "namespace": ns,
            "name": name,
            "common_name": info.common_name,
            "issuer": info.issuer,
            "not_before": info.not_before.isoformat(),
            "not_after": info.not_after.isoformat(),
            "days_left": info.days_left,
            "badge": badge(info.days_left, WARN_DAYS, CRITICAL_DAYS),
            "fingerprint": info.fingerprint,
        }
        for ns, name, info in rows
    ]

@app.get("/api/problems")
def api_problems():
    try:
        problems = extract_problems(list_tls_secrets(NAMESPACES))
    except ApiException as exc:
        raise HTTPException(status_code=502, detail=f"Kubernetes API error {exc.status}")
    return problems


@app.get("/api/bindings")
def api_bindings():
    try:
        secrets = list_tls_secrets(NAMESPACES)
        ingresses = list_ingresses(NAMESPACES)
        return extract_domain_bindings(secrets, ingresses)
    except ApiException as exc:
        raise HTTPException(status_code=502, detail=f"Kubernetes API error {exc.status}")


@app.post("/api/alerts/test")
def api_test_alert():
    return alert_manager.send_test_alert()


@app.get("/api/settings")
def api_settings():
    return {
        "warning_days": WARN_DAYS,
        "critical_days": CRITICAL_DAYS,
        "watched_namespaces": NAMESPACES if NAMESPACES else "all",
        "slack_configured": bool(os.getenv("SLACK_WEBHOOK_URL")),
        "email_configured": bool(os.getenv("SMTP_HOST")),
    }

STATIC_DIR = Path(__file__).parent / "static"

@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC_DIR / "index.html")