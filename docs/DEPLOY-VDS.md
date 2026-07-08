# Deploying SSLert on a VDS (with a host nginx and a neighbouring project)

This guide covers deploying SSLert on a VDS that already runs another
project. The goal is **zero interference**: SSLert cannot steal ports,
exhaust memory, or be reached directly from the internet.

---

## Architecture

```
Internet ──▶ host nginx (:80/:443)
                ├── sslert.com        ──▶ 127.0.0.1:5173  (SSLert container)
                └── other-project …  ──▶ 127.0.0.1:XXXX  (other service)
```

- **Host nginx** terminates TLS and routes by `server_name` to the
  correct backend on localhost.
- **SSLert runs in Docker** with its web port bound to `127.0.0.1`
  only — it is invisible from the public internet.
- **Memory limits** prevent OOM cascades to the host or the neighbour.
- **Docker's default bridge network** isolates SSLert's internal
  traffic (api ↔ web) from everything else on the host.

---

## Prerequisites

```bash
# On the VDS:
docker --version          # ≥ 20.10
docker compose version    # ≥ 2.0
nginx -v                  # the host nginx you already have
certbot --version         # for Let's Encrypt TLS certs
```

---

## Step 1 — Clone & configure

```bash
cd /opt
git clone https://github.com/einperegrin/sslert.git
cd sslert

cp .env.example .env
```

Edit `.env`:

| Variable | Set to | Notes |
|----------|--------|-------|
| `RESEND_API_KEY` | your key | Optional — without it, alerts go to stdout |
| `ALERT_EMAIL_TO` | `you@example.com` | Where cert-expiry alerts are sent |
| `ALERT_EMAIL_FROM` | `sslert@yourdomain.com` | Domain must be verified in Resend |
| `WEB_PORT` | `5173` (or another free port) | Must not collide with the other project |

> **Port collision check**: `ss -tlnp | grep 5173` — if something is
> already listening, pick a different `WEB_PORT`.

---

## Step 2 — The override file

The repo ships `docker-compose.override.yml` which:

1. Binds the web port to `127.0.0.1` only (no public exposure).
2. Sets `mem_limit` on both services (api: 512 MB, web: 128 MB).
3. Sets `oom_score_adj: 500` — under memory pressure the kernel
   prefers killing SSLert containers over critical host processes.

No edits needed — it picks up `WEB_PORT` from `.env` automatically.

Verify the merged config:

```bash
docker compose config
```

You should see `127.0.0.1:5173:80` under `web.ports`, not `5173:80`.

---

## Step 3 — Build & start

```bash
docker compose up -d --build
```

Verify:

```bash
# Container is up and healthy
docker compose ps

# Only reachable from localhost, not from the internet
curl -s http://127.0.0.1:5173/health
# → {"ok":true}

# From outside should timeout / be refused
# (test from your local machine)
# curl http://YOUR_VDS_IP:5173/health  → should fail
```

---

## Step 4 — Host nginx reverse proxy + TLS

Create a new server block in your host nginx. This assumes you already
have a TLS setup (certbot) for the other project — we just add a new
server block for SSLert.

```nginx
# /etc/nginx/sites-available/sslert.com
server {
    listen 80;
    server_name sslert.com www.sslert.com;

    # ACME challenge for certbot
    location /.well-known/acme-challenge/ {
        root /var/www/certbot;
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl http2;
    server_name sslert.com www.sslert.com;

    # TLS certs (adjust paths to your certbot layout)
    ssl_certificate     /etc/letsencrypt/live/sslert.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sslert.com/privkey.pem;

    # Modern TLS config (matches Mozilla intermediate, July 2025)
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSLert:10m;
    ssl_session_timeout 1d;

    # Security headers (mirror the in-container nginx, but here they
    # apply to the TLS hop — the in-container headers are still present
    # on the proxied response and nginx will merge them).
    #
    # NOTE: includeSubDomains enforces HTTPS on ALL subdomains of
    # sslert.com. If the neighbouring project runs on a subdomain of
    # the same root domain, it will also be forced to HTTPS. Remove
    # includeSubDomains if that is a problem.
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;

    # Proxy to the SSLert container on localhost.
    # 127.0.0.1:5173 is the port from WEB_PORT in .env.
    location / {
        proxy_pass http://127.0.0.1:5173;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Authorization     $http_authorization;

        # Don't buffer SSE / streaming responses
        proxy_buffering off;
    }
}
```

Enable and test:

```bash
sudo ln -s /etc/nginx/sites-available/sslert.com /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

### Obtain TLS certs (if not already present)

```bash
sudo certbot certonly --webroot -w /var/www/certbot \
  -d sslert.com -d www.sslert.com \
  --email you@example.com --agree-tos --no-eff-email
```

Certbot will place certs in `/etc/letsencrypt/live/sslert.com/`.
Reload nginx after:

```bash
sudo systemctl reload nginx
```

### Auto-renewal

If you don't already have a certbot renew timer:

```bash
sudo systemctl enable --now certbot.timer
# Or add to crontab:
# 0 3 * * * certbot renew --quiet --post-hook "systemctl reload nginx"
```

---

## Step 5 — Create the admin API token

```bash
docker compose exec api npm run token:create -- --label "admin"
```

Copy the token, open `https://sslert.com`, and log in with it.

---

## Step 6 — Backups

SQLite lives in the `sslert-data` Docker volume. Back it up daily:

```bash
# One-off backup
docker compose exec -T api npm run backup:create -- /tmp/backup.tar.gz
docker compose cp api:/tmp/backup.tar.gz /opt/backups/sslert-$(date +%Y%m%d-%H%M%S).tar.gz
docker compose exec -T api rm /tmp/backup.tar.gz
```

### Cron job (add to `crontab -e`)

```bash
# Daily SSLert backup at 4:00 AM
0 4 * * * cd /opt/sslert && docker compose exec -T api npm run backup:create -- /tmp/backup.tar.gz && docker compose cp api:/tmp/backup.tar.gz /opt/backups/sslert-$(date +\%Y\%m\%d).tar.gz && docker compose exec -T api rm /tmp/backup.tar.gz
```

> Consider also off-site replication (`rsync` / `rclone` to S3/B2) for
> the `/opt/backups/` directory.

---

## Isolation guarantees

| Concern | How it's handled |
|---------|-----------------|
| **Port collision** | `WEB_PORT` in `.env` — pick a free port. Container binds to `127.0.0.1` only. |
| **Public exposure** | Container port is `127.0.0.1:5173`, not `0.0.0.0:5173`. Only host nginx can reach it. |
| **Memory OOM** | `mem_limit` on both services (api 512 MB, web 128 MB). `oom_score_adj: 500` makes the kernel prefer killing these containers over host processes. |
| **Disk exhaustion** | SQLite is a single file in a named volume. No log files grow indefinitely — logs go to `docker logs` (rotate via Docker's `json-file` log driver). |
| **Network isolation** | Docker's default bridge network. SSLert's internal api ↔ web traffic stays on the Docker bridge, invisible to the host network. |
| **Process isolation** | Containers run with `cap_drop: ALL`, `no-new-privileges`, read-only rootfs. No host PID namespace sharing. |
| **Log rotation** | Per-container `logging` config in `docker-compose.override.yml` (`max-size: 10m`, `max-file: 3`). Self-contained — does not touch the global Docker daemon config. |

---

## Upgrading

```bash
cd /opt/sslert
git pull
docker compose up -d --build
```

The entrypoint automatically repairs `/app/data` ownership on every
start, so volume upgrades are safe.

---

## Troubleshooting

### `502 Bad Gateway` from host nginx

```bash
# Is the container up?
docker compose ps

# Is it listening on localhost?
curl -s http://127.0.0.1:5173/health

# Check container logs
docker compose logs --tail=50
```

### `SqliteError: attempt to write a readonly database`

```bash
docker compose exec api chown -R 10001:10001 /app/data
docker compose restart api
```

### Port already in use

```bash
ss -tlnp | grep 5173
# If another process is squatting, change WEB_PORT in .env
```

### Certbot renewal fails

```bash
sudo certbot renew --dry-run
# Check that /.well-known/acme-challenge/ is served by your host nginx
# and that /var/www/certbot exists and is writable by certbot.
```

---

## Quick reference

```bash
# Start
cd /opt/sslert && docker compose up -d --build

# Stop
docker compose down

# Logs
docker compose logs -f

# Health
curl -s http://127.0.0.1:5173/health

# Create token
docker compose exec api npm run token:create -- --label "admin"

# Backup
docker compose exec api npm run backup:create

# Update
git pull && docker compose up -d --build
```
