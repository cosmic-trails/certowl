# 🦉 CertOwl — Kubernetes TLS Certificate Watcher

A lightweight, zero-dependency frontend dashboard and sentinel designed to watch `kubernetes.io/tls` Secrets across a Kubernetes cluster. CertOwl tracks certificate lifecycles, maps Ingress domain bindings, catches malformed/broken secrets, and dispatches proactive expiry notifications via Slack and Email.

---

## ✨ Features

- **📊 Real-time Dashboard:** Live overview of cluster TLS certificates categorized into Healthy (green), Expiring Soon (yellow), and Critical/Expired (red).
- **🔍 Search & Filter:** Instant client-side search across namespaces, secret names, and Common Names (CN), with sortable table headers and pagination.
- **🚨 Needs Attention Diagnostics:** Detects and flags broken TLS secrets (unparseable PEM data, missing `tls.crt` keys) with detailed error diagnostics.
- **🌐 Domain Bindings & Ingress Mapping:** Inspects Kubernetes Ingress resources to map hostnames to TLS Secrets and detect orphaned/unreferenced certificates.
- **🔔 Proactive Alerting:** Background scanner that sends notifications to **Slack** channels and **Email** (SMTP) when certificates enter warning or critical windows, with state-change deduplication.
- **⚡ Ingress-Aware Observability:** Structured access logging with client IP resolution from `X-Forwarded-For` / `X-Real-IP` proxies and request latency tracking.
- **🔒 Security-First Design:** Strict read-only Kubernetes RBAC, non-root container execution, and zero private key exposure (private keys are never read or transmitted).

---

## 🏗️ Architecture

```
                       +-------------------------------+
                       |      Kubernetes API Server    |
                       +---------------+---------------+
                                       |
                   (Read-only: secrets, ingresses)
                                       |
                                       v
+-----------------------------------------------------------------------------+
|                               CertOwl Pod                                   |
|                                                                             |
|  +--------------------+     +-------------------+     +------------------+  |
|  |   X.509 Parser     |     |   Ingress Mapper  |     |   Alert Engine   |  |
|  |  (cryptography.io) |     | (Domain Bindings) |     |  (Slack & Email) |  |
|  +---------+----------+     +---------+---------+     +--------+---------+  |
|            |                          |                        |            |
|            +--------------------+     |     +------------------+            |
|                                 |     |     |                               |
|                                 v     v     v                               |
|                           +--------------------+                            |
|                           |  FastAPI Backend   |                            |
|                           | (/api/certs, etc.) |                            |
|                           +---------+----------+                            |
|                                     |                                       |
|                                     v                                       |
|                           +--------------------+                            |
|                           | Single-Page UI     |                            |
|                           | (HTML / CSS / JS)  |                            |
|                           +--------------------+                            |
+-----------------------------------------------------------------------------+
```

---

## 🚀 Quick Start (Local Development)

### Prerequisites

- Python 3.10+
- Access to a Kubernetes cluster (`~/.kube/config`)

### Setup

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/your-username/certowl.git](https://github.ibm.com/mkulamar/certowl.git)
   cd certowl
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application:**
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```

5. **Open the dashboard:**
   Navigate to [http://localhost:8000](http://localhost:8000) in your browser.

---

## 🧪 Running Tests

CertOwl includes an automated test suite verifying certificate parsing, problem extraction, domain binding mapping, IP resolution, and alert dispatchers without requiring live credentials:

```bash
pytest -v
```

---

## 🐳 Containerization (Build & Push Image)

CertOwl includes a lightweight, secure [`Dockerfile`](Dockerfile) based on `python:3.12-slim` running as a non-root user (`UID 10001`).

### 1. Build the Docker Image
```bash
docker build -t certowl:latest .
```

### 2. Test Running via Docker Locally
To run the container locally with your host's Kubernetes configuration:
```bash
docker run -d \
  --name certowl \
  -p 8000:8000 \
  -v ~/.kube/config:/srv/.kube/config:ro \
  -e KUBECONFIG=/srv/.kube/config \
  certowl:latest
```
Open [http://localhost:8000](http://localhost:8000) to view the dashboard.

### 3. Tag and Push to Container Registry
Tag the image for your registry (Docker Hub, GitHub Packages `ghcr.io`, or cloud registry) and push:

**Docker Hub:**
```bash
docker tag certowl:latest <dockerhub-username>/certowl:v1.0.0
docker push <dockerhub-username>/certowl:v1.0.0
```

**GitHub Container Registry (GHCR):**
```bash
docker tag certowl:latest ghcr.io/<github-username>/certowl:v1.0.0
docker push ghcr.io/<github-username>/certowl:v1.0.0
```

---

## ☸️ Kubernetes Deployment

Production-grade Kubernetes manifests are provided in the [`k8s/`](k8s/) directory.

### 1. Configure Thresholds (`k8s/configmap.yaml`)

Edit [`k8s/configmap.yaml`](k8s/configmap.yaml) to customize your monitoring rules:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: certowl-config
  namespace: certowl
data:
  EXPIRY_WARNING_DAYS: "30"     # Warning threshold (yellow)
  EXPIRY_CRITICAL_DAYS: "7"     # Critical threshold (red)
  WATCH_NAMESPACES: ""          # Comma-separated namespaces (empty = all)
  ALERT_CHECK_MINUTES: "60"     # Expiry check interval
```

### 2. Configure Alert Credentials (Optional)

Copy [`k8s/secret.example.yaml`](k8s/secret.example.yaml) to `k8s/secret.yaml` and supply your credentials:

```bash
cp k8s/secret.example.yaml k8s/secret.yaml
```

Edit `k8s/secret.yaml`:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: certowl-alerts-secret
  namespace: certowl
type: Opaque
stringData:
  # Slack incoming webhook (optional)
  SLACK_WEBHOOK_URL: "https://hooks.slack.com/services/T.../B.../..."
  # SMTP email configuration (optional)
  SMTP_HOST: "smtp.gmail.com"
  SMTP_PORT: "587"
  SMTP_USER: "alerts@example.com"
  SMTP_PASSWORD: "app-specific-password"
  ALERT_EMAIL_FROM: "alerts@example.com"
  ALERT_EMAIL_TO: "devops-team@example.com,oncall@example.com"
```

> **Note:** If neither Slack nor Email is configured, CertOwl will run normally in dashboard-only mode.

### 3. Expose via Ingress (`k8s/ingress.yaml`)

Edit [`k8s/ingress.yaml`](k8s/ingress.yaml) to set your cluster's hostname/domain and ingress controller annotation:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: certowl
  namespace: certowl
  annotations:
    kubernetes.io/ingress.class: public-iks-k8s-nginx  # or nginx, traefik, etc.
spec:
  tls:
    - hosts:
        - certowl.your-cluster-domain.com
      secretName: certowl-tls
  rules:
    - host: certowl.your-cluster-domain.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: certowl
                port:
                  name: http
```

### 4. Update Deployment Image (`k8s/deployment.yaml`)

Update the container image in [`k8s/deployment.yaml`](k8s/deployment.yaml) to point to your published registry image:

```yaml
spec:
  template:
    spec:
      containers:
        - name: certowl
          image: ghcr.io/<github-username>/certowl:v1.0.0  # or <dockerhub-username>/certowl:v1.0.0
```

*Or update it on the fly using Kustomize:*
```bash
cd k8s && kustomize edit set image certowl=ghcr.io/<github-username>/certowl:v1.0.0 && cd ..
```

### 5. Deploy to Cluster

Deploy all manifests using Kustomize:

```bash
kubectl apply -k k8s/
```

Verify deployment status:
```bash
kubectl get pods,svc,ingress -n certowl
kubectl logs -n certowl -l app.kubernetes.io/name=certowl
```

### 6. Accessing the Dashboard

- **Via Ingress Domain:** Navigate to `https://certowl.your-cluster-domain.com` in your browser.
- **Via Port-Forward (Direct/Internal access):**
  ```bash
  kubectl port-forward -n certowl svc/certowl 8080:80
  ```
  Then open [http://localhost:8080](http://localhost:8080) in your browser.

---

## 📡 REST API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Dashboard web application |
| `/api/certs` | `GET` | List all parsed TLS certificates with expiry calculations |
| `/api/problems` | `GET` | List broken, unparseable, or missing TLS secrets |
| `/api/bindings` | `GET` | Map of Secrets to Ingress hostnames and usage status |
| `/api/settings` | `GET` | Active runtime thresholds and alert channel status |
| `/api/alerts/test` | `POST` | Trigger an immediate test notification to Slack / Email |
| `/healthz` | `GET` | Liveness probe endpoint |
| `/readyz` | `GET` | Readiness probe endpoint (verifies Kubernetes API reachability) |

---

## 🔐 Security & RBAC Policy

CertOwl adheres strictly to the principle of least privilege:
- **RBAC:** Requires only `get`, `list`, and `watch` permissions on `secrets` and `ingresses`. It does not require create, update, delete, or patch permissions.
- **Private Key Safety:** CertOwl only reads `tls.crt` for X.509 metadata. `tls.key` is never loaded into memory, decoded, or exposed.
- **Container Security:** Runs as a non-root user (`UID 10001`), drops all Linux capabilities, and blocks privilege escalation.

---

## 📄 License

Apache-2.0 License. See `LICENSE` for details.
