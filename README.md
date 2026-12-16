# HeavyDuty MultiChecker

Authorized sandbox verification dashboard. Frontend is static HTML/CSS/JS; all
processing, billing and authentication live in the FastAPI backend.

Author: **@Heavyduty4** — Telegram: https://t.me/Heavyduty4

## Layout

| Path | Purpose |
|---|---|
| `frontend/` | Static dashboard (served by the backend at `/`) |
| `backend/app.py` | Routes, SSE stream, job runner |
| `backend/db.py` | SQLite schema + atomic credit ledger |
| `backend/security.py` | PBKDF2 hashing, sessions, RBAC |
| `backend/tokens.py` | `TOK-XXXX-CREDITS` generator |
| `backend/engines/` | Gate ports + proxy pipeline |

## Local install

```bash
cp .env.example .env      # set HDMC_SECRET and HDMC_ADMIN_PASS
./run.sh
```

Open http://127.0.0.1:8000 and sign in with `HDMC_ADMIN_USER` / `HDMC_ADMIN_PASS`.

## Hosted deployment

```
uvicorn app:app --host 0.0.0.0 --port 8000 --proxy-headers
```

Put it behind nginx/Caddy with TLS. Set `HDMC_COOKIE_SECURE=1` and a long
`HDMC_SECRET`. Persist `data/` on a volume.

nginx needs SSE passthrough:

```nginx
location /api/stream {
    proxy_pass http://127.0.0.1:8000;
    proxy_buffering off;
    proxy_read_timeout 3600s;
}
location / {
    proxy_pass http://127.0.0.1:8000;
}
```

## Credit policy

* 1 credit is reserved when a record starts.
* Refunded automatically when the result is `DECLINED` or `ERROR`.
* Kept when the result is `APPROVED` or `3DS`.
* Every movement writes a `transactions` row inside the same `BEGIN IMMEDIATE`.

## Token lifecycle

`AVAILABLE → ACTIVE → (EXHAUSTED | REVOKED | EXPIRED)`

Redeeming binds the token to the first account. Re-entering the same token on
another device returns the current balance without adding credits. When the
balance reaches 0 the token flips to `EXHAUSTED` and stops working.

## API

| Method | Path | Auth |
|---|---|---|
| POST | `/api/auth/register` | — |
| POST | `/api/auth/login` | — |
| POST | `/api/auth/logout` | user |
| GET | `/api/me` | user |
| GET | `/api/stream` | user (SSE) |
| GET | `/api/gates` | user |
| GET | `/api/packages` | user |
| POST | `/api/tokens/redeem` | user |
| GET | `/api/transactions` | user |
| POST | `/api/proxies` | user |
| GET | `/api/proxies` | user |
| POST | `/api/upload` | user |
| POST | `/api/jobs` | user |
| POST | `/api/jobs/{id}/stop` | user |
| GET | `/api/jobs/{id}` | user |
| GET | `/api/stats` | user |
| POST | `/api/admin/tokens` | admin |
| GET | `/api/admin/tokens` | admin |
| POST | `/api/admin/tokens/{t}/revoke` | admin |
| GET | `/api/admin/users` | admin |
| POST | `/api/admin/credits` | admin |
| GET | `/api/admin/audit` | admin |

Interactive docs: `/api/docs`.

## Notes on the gates

* `AUTH` runs the `sauth` setup-intent flow against `dilaboards.com` plus any
  optional WooCommerce site supplied in the dashboard.
* `CHARGE_A` runs the BetterWorld `$2.00` donate flow.
* `CHARGE_B` runs the GiveWP `$2.00` donate flow.
* The proxy checker geo-filters to US, requires a successful load of
  `https://emireren.betterworld.org/donate`, then requires `api.stripe.com`
  reachability (`/healthcheck` 200 + `/v1/charges` 401) with verified TLS.