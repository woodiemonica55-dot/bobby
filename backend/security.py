import hashlib, hmac, os, secrets, time
from fastapi import Cookie, Depends, HTTPException
import db
from config import COOKIE_NAME, SESSION_HOURS

ITER = 240_000

def hash_pw(pw: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, ITER)
    return f"pbkdf2${ITER}${salt.hex()}${dk.hex()}"

def verify_pw(pw: str, stored: str) -> bool:
    try:
        _, it, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False

def new_session(user_id: int) -> str:
    tok = secrets.token_urlsafe(32)
    with db.connect() as c:
        c.execute("INSERT INTO sessions(token,user_id,expires_at,created_at) VALUES(?,?,?,?)",
                  (tok, user_id, time.time() + SESSION_HOURS * 3600, db.now()))
    return tok

def kill_session(tok: str):
    with db.connect() as c:
        c.execute("DELETE FROM sessions WHERE token=?", (tok,))

def current_user(session: str | None = Cookie(default=None, alias=COOKIE_NAME)):
    if not session:
        raise HTTPException(401, "not signed in")
    with db.connect() as c:
        row = c.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id "
            "WHERE s.token=? AND s.expires_at>?", (session, time.time())).fetchone()
    if not row:
        raise HTTPException(401, "session expired")
    return dict(row)

def admin_user(user=Depends(current_user)):
    if user["role"] != "admin":
        raise HTTPException(403, "administrator only")
    return user