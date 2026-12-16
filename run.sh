#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] || cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install -q -r backend/requirements.txt
mkdir -p data
cd backend
exec python -m uvicorn app:app --host "${HDMC_HOST:-127.0.0.1}" --port "${HDMC_PORT:-8000}"