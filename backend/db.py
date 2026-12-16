import os, sqlite3, time
from contextlib import contextmanager
from config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  credits INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires_at REAL NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens(
  token TEXT PRIMARY KEY,
  credits INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'AVAILABLE',
  bound_user INTEGER,
  created_by INTEGER,
  config TEXT,
  created_at TEXT NOT NULL,
  redeemed_at TEXT
);
CREATE TABLE IF NOT EXISTS transactions(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  delta INTEGER NOT NULL,
  reason TEXT NOT NULL,
  ref TEXT,
  balance_after INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs(
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  gate TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running',
  total INTEGER NOT NULL DEFAULT 0,
  done INTEGER NOT NULL DEFAULT 0,
  approved INTEGER NOT NULL DEFAULT 0,
  threeds INTEGER NOT NULL DEFAULT 0,
  declined INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  ended_at TEXT
);
CREATE TABLE IF NOT EXISTS job_results(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id TEXT NOT NULL,
  card TEXT NOT NULL,
  status TEXT NOT NULL,
  response TEXT,
  proxy TEXT,
  site TEXT,
  ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_state(
  user_id INTEGER PRIMARY KEY,
  proxies TEXT NOT NULL DEFAULT '',
  proxy_type TEXT NOT NULL DEFAULT 'http'
);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor INTEGER,
  action TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_tx_user ON transactions(user_id, id DESC);
CREATE INDEX IF NOT EXISTS ix_res_job ON job_results(job_id, id);
"""

def now():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())

@contextmanager
def connect():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH, timeout=20, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA foreign_keys=ON")
        yield c
    finally:
        c.close()

def init():
    with connect() as c:
        c.executescript(SCHEMA)

def audit(actor, action, detail=""):
    with connect() as c:
        c.execute("INSERT INTO audit(actor,action,detail,created_at) VALUES(?,?,?,?)",
                  (actor, action, detail, now()))

# ── atomic ledger ──────────────────────────────────────────────────────
def try_deduct(user_id: int, amount: int, reason: str, ref: str = "") -> bool:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT credits FROM users WHERE id=?", (user_id,)).fetchone()
        if not row or row["credits"] < amount:
            c.execute("COMMIT")
            return False
        bal = row["credits"] - amount
        c.execute("UPDATE users SET credits=? WHERE id=?", (bal, user_id))
        c.execute("INSERT INTO transactions(user_id,delta,reason,ref,balance_after,created_at)"
                  " VALUES(?,?,?,?,?,?)", (user_id, -amount, reason, ref, bal, now()))
        if bal == 0:
            c.execute("UPDATE tokens SET status='EXHAUSTED'"
                      " WHERE bound_user=? AND status='ACTIVE'", (user_id,))
        c.execute("COMMIT")
        return True

def credit(user_id: int, amount: int, reason: str, ref: str = "") -> int:
    with connect() as c:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT credits FROM users WHERE id=?", (user_id,)).fetchone()
        bal = (row["credits"] if row else 0) + amount
        c.execute("UPDATE users SET credits=? WHERE id=?", (bal, user_id))
        c.execute("INSERT INTO transactions(user_id,delta,reason,ref,balance_after,created_at)"
                  " VALUES(?,?,?,?,?,?)", (user_id, amount, reason, ref, bal, now()))
        c.execute("COMMIT")
        return bal

def balance(user_id: int) -> int:
    with connect() as c:
        row = c.execute("SELECT credits FROM users WHERE id=?", (user_id,)).fetchone()
        return row["credits"] if row else 0