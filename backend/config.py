import os
from dotenv import load_dotenv

load_dotenv()

SECRET          = os.getenv("HDMC_SECRET", "i-am-real-rasbobby")
DB_PATH         = os.getenv("HDMC_DB", "data/hdmc.db")
HOST            = os.getenv("HDMC_HOST", "127.0.0.1")
PORT            = int(os.getenv("HDMC_PORT", "8000"))

ADMIN_USER      = os.getenv("HDMC_ADMIN_USER", "heavyduty")
ADMIN_PASS      = os.getenv("HDMC_ADMIN_PASS", "Wonder@god44")

MAX_RECORDS     = int(os.getenv("HDMC_MAX_RECORDS", "200"))
CONCURRENCY     = int(os.getenv("HDMC_CONCURRENCY", "8"))
SESSION_HOURS   = int(os.getenv("HDMC_SESSION_HOURS", "72"))
RATE_PER_MIN    = int(os.getenv("HDMC_RATE_PER_MIN", "90"))

# AUTH runs direct-first; CHARGE gates are proxy-only.
DIRECT_FALLBACK    = os.getenv("HDMC_ALLOW_DIRECT_FALLBACK", "1") == "1"
DIRECT_CONCURRENCY = int(os.getenv("HDMC_DIRECT_CONCURRENCY", "8"))
PROXY_CONCURRENCY  = int(os.getenv("HDMC_PROXY_CONCURRENCY", "40"))

PROXY_US_ONLY   = os.getenv("HDMC_PROXY_US_ONLY", "1") == "0"
GATE_URL        = os.getenv("HDMC_GATE_URL", "https://google.com")
STRIPE_HOST     = os.getenv("HDMC_STRIPE_HOST", "https://api.stripe.com")
CAPTCHA_KEY     = os.getenv("HDMC_CAPTCHA_KEY", "")
COOKIE_SECURE   = os.getenv("HDMC_COOKIE_SECURE", "0") == "1"

COOKIE_NAME     = "hdmc_session"

PACKAGES = {500: 10.00, 750: 15.00, 1000: 20.00}