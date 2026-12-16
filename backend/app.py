import asyncio, io, json, os, time, uuid
from collections import defaultdict
from fastapi import FastAPI, Depends, HTTPException, Request, UploadFile, File, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import config, db, security, tokens
from engines import GATES, describe
from engines.net import ProxyPool, GATE_POLICY, DIRECT_CONCURRENCY, policy_for
from engines import proxcheck

app = FastAPI(title="HeavyDuty MultiChecker", docs_url="/api/docs")
app.add_middleware(CORSMiddleware, allow_credentials=True,
                   allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

BUS: dict[int, list[asyncio.Queue]] = defaultdict(list)
JOB_TASKS: dict[str, asyncio.Task] = {}
STOP_FLAGS: dict[str, bool] = {}


@app.on_event("startup")
def _boot():
    db.init()
    with db.connect() as c:
        if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            c.execute("INSERT INTO users(username,pw_hash,role,credits,created_at)"
                      " VALUES(?,?,'admin',0,?)",
                      (config.ADMIN_USER, security.hash_pw(config.ADMIN_PASS), db.now()))
            db.audit(None, "bootstrap_admin", config.ADMIN_USER)


def emit(user_id: int, event: str, data: dict):
    for q in list(BUS.get(user_id, [])):
        try:
            q.put_nowait((event, data))
        except asyncio.QueueFull:
            pass


class Creds(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=6, max_length=128)


class Redeem(BaseModel):
    token: str


class ProxyIn(BaseModel):
    text: str
    proxy_type: str = "http"


class JobIn(BaseModel):
    gate: str
    cards: str = ""
    extra_site: str = ""


class GenToken(BaseModel):
    package: int
    config: str | None = None


class Adjust(BaseModel):
    user_id: int
    amount: int
    note: str = ""


@app.post("/api/auth/register")
def register(body: Creds):
    with db.connect() as c:
        if c.execute("SELECT 1 FROM users WHERE username=?", (body.username,)).fetchone():
            raise HTTPException(409, "username taken")
        c.execute("INSERT INTO users(username,pw_hash,role,credits,created_at)"
                  " VALUES(?,?,'user',0,?)", (body.username, security.hash_pw(body.password), db.now()))
        uid = c.execute("SELECT id FROM users WHERE username=?", (body.username,)).fetchone()["id"]
    return {"ok": True, "user": {"id": uid, "username": body.username, "credits": 0, "role": "user"}}


@app.post("/api/auth/login")
def login(body: Creds):
    with db.connect() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
    if not row or not security.verify_pw(body.password, row["pw_hash"]):
        raise HTTPException(401, "invalid credentials")
    tok = security.new_session(row["id"])
    resp = JSONResponse({"ok": True, "user": {"id": row["id"], "username": row["username"],
                                              "credits": row["credits"], "role": row["role"]}})
    resp.set_cookie(config.COOKIE_NAME, tok, httponly=True, samesite="lax",
                    secure=config.COOKIE_SECURE, max_age=config.SESSION_HOURS * 3600)
    return resp


@app.post("/api/auth/logout")
def logout(user=Depends(security.current_user), request: Request = None):
    security.kill_session(request.cookies.get(config.COOKIE_NAME, ""))
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(config.COOKIE_NAME)
    return resp


@app.get("/api/me")
def me(user=Depends(security.current_user)):
    return {"id": user["id"], "username": user["username"],
            "credits": db.balance(user["id"]), "role": user["role"]}


@app.get("/api/stream")
async def stream(user=Depends(security.current_user)):
    q: asyncio.Queue = asyncio.Queue(maxsize=400)
    BUS[user["id"]].append(q)

    async def gen():
        try:
            yield "event: hello\ndata: {}\n\n"
            while True:
                try:
                    ev, data = await asyncio.wait_for(q.get(), timeout=20)
                    yield f"event: {ev}\ndata: {json.dumps(data)}\n\n"
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
        finally:
            BUS[user["id"]].remove(q)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/packages")
def packages():
    return [{"credits": k, "price": v} for k, v in config.PACKAGES.items()]


@app.get("/api/gates")
def gates():
    data = describe()
    for item in data:
        key = item.get("id") or item.get("gate")
        item["proxy_policy"] = GATE_POLICY.get(key, "required")
    return data


@app.post("/api/tokens/redeem")
def redeem(body: Redeem, user=Depends(security.current_user)):
    tok = body.token.strip().upper()
    with db.connect() as c:
        row = c.execute("SELECT * FROM tokens WHERE token=?", (tok,)).fetchone()
    if not row:
        raise HTTPException(400, "invalid token")
    if row["status"] in ("REVOKED", "EXPIRED", "EXHAUSTED"):
        raise HTTPException(400, f"token {row['status'].lower()}")
    if row["bound_user"] not in (None, user["id"]):
        raise HTTPException(400, "token already bound to another account")

    if row["bound_user"] == user["id"]:
        bal = db.balance(user["id"])
        if row["status"] == "ACTIVE" and bal > 0:
            return {"ok": True, "credits": bal, "added": 0, "message": "balance restored"}
        raise HTTPException(400, "token exhausted")

    with db.connect() as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute("UPDATE tokens SET bound_user=?, status='ACTIVE', redeemed_at=? WHERE token=?",
                  (user["id"], db.now(), tok))
        c.execute("COMMIT")
    bal = db.credit(user["id"], row["credits"], "token_redeem", tok)
    db.audit(user["id"], "token_redeem", f"{tok} +{row['credits']}")
    emit(user["id"], "balance", {"credits": bal})
    return {"ok": True, "credits": bal, "added": row["credits"],
            "message": f"{row['credits']} credits added"}


@app.get("/api/transactions")
def transactions(user=Depends(security.current_user)):
    with db.connect() as c:
        rows = c.execute("SELECT delta,reason,ref,balance_after,created_at FROM transactions"
                         " WHERE user_id=? ORDER BY id DESC LIMIT 100", (user["id"],)).fetchall()
    return [dict(r) for r in rows]


def _store_proxies(user_id: int, text: str, ptype: str):
    with db.connect() as c:
        c.execute("INSERT INTO user_state(user_id,proxies,proxy_type) VALUES(?,?,?)"
                  " ON CONFLICT(user_id) DO UPDATE SET proxies=excluded.proxies,"
                  " proxy_type=excluded.proxy_type", (user_id, text, ptype))


def _load_proxies(user_id: int):
    with db.connect() as c:
        row = c.execute("SELECT proxies,proxy_type FROM user_state WHERE user_id=?",
                        (user_id,)).fetchone()
    return (row["proxies"].splitlines() if row else [], row["proxy_type"] if row else "http")


@app.post("/api/proxies")
async def proxies(body: ProxyIn, user=Depends(security.current_user)):
    raw = [l.strip() for l in body.text.splitlines() if l.strip()]
    if not raw:
        raise HTTPException(400, "no proxies supplied")
    if len(raw) > 200:
        raise HTTPException(400, "too many proxies (max 200)")

    stats, live = await proxcheck.run(raw, body.proxy_type,
                                      on_event=lambda ev: emit(user["id"], "proxy", ev))
    _store_proxies(user["id"], "\n".join(live), body.proxy_type)
    emit(user["id"], "proxies", {"count": len(live)})
    return {"stats": stats, "live": live, "count": len(live)}


@app.get("/api/proxies")
def proxies_get(user=Depends(security.current_user)):
    text, ptype = _load_proxies(user["id"])
    return {"proxies": [p for p in text if p.strip()], "proxy_type": ptype}


def _clean_cards(text: str):
    out, seen = [], set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "|" not in line:
            continue
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out


@app.post("/api/upload")
async def upload(file: UploadFile = File(...), user=Depends(security.current_user)):
    if not file.filename.lower().endswith(".txt"):
        raise HTTPException(400, "only .txt files accepted")
    raw = (await file.read()).decode("utf-8", "ignore")
    if len(raw) > 2_000_000:
        raise HTTPException(400, "file too large")
    cards = _clean_cards(raw)
    return {"cards": cards, "count": len(cards)}


@app.post("/api/jobs")
async def start_job(body: JobIn, user=Depends(security.current_user)):
    if body.gate not in GATES:
        raise HTTPException(400, "unknown gate")

    policy = policy_for(body.gate)
    cards = _clean_cards(body.cards)
    if not cards:
        raise HTTPException(400, "no valid records")
    if len(cards) > config.MAX_RECORDS:
        raise HTTPException(413, f"maximum {config.MAX_RECORDS} records per batch")
    if db.balance(user["id"]) < 1:
        raise HTTPException(402, "insufficient credits")

    if policy == "required":
        text, ptype = _load_proxies(user["id"])
        raw_proxies = [p for p in text if p.strip()]
        if not raw_proxies:
            raise HTTPException(428, "this gate runs on proxies — load and check a list first")
        pool = ProxyPool(raw_proxies, ptype)
        if not len(pool):
            raise HTTPException(400, "no parsable proxies")
        pool.assume_ready()          # list is already validated by /api/proxies
        conc = max(1, min(config.CONCURRENCY, len(pool)))
        route = "proxy"
    else:
        pool = ProxyPool([])
        conc = max(1, DIRECT_CONCURRENCY)
        route = "direct"

    job_id = uuid.uuid4().hex[:12]
    with db.connect() as c:
        c.execute("INSERT INTO jobs(id,user_id,gate,status,total,created_at)"
                  " VALUES(?,?,?,'running',?,?)", (job_id, user["id"], body.gate, len(cards), db.now()))

    STOP_FLAGS[job_id] = False
    JOB_TASKS[job_id] = asyncio.create_task(
        _runner(job_id, user["id"], body.gate, cards, pool, body.extra_site, conc, route))
    return {"job_id": job_id, "total": len(cards), "route": route, "concurrency": conc}


@app.post("/api/jobs/{job_id}/stop")
def stop_job(job_id: str, user=Depends(security.current_user)):
    STOP_FLAGS[job_id] = True
    return {"ok": True}


async def _runner(job_id, user_id, gate, cards, pool, extra_site, conc, route):
    mod = GATES[gate]["module"]
    billable = GATES[gate]["billable"]
    sem = asyncio.Semaphore(conc)

    extra = [extra_site] if extra_site.strip() else []
    done = approved = threeds = declined = errors = 0
    lock = asyncio.Lock()
    exhausted = False

    emit(user_id, "status", {"job_id": job_id, "state": "running", "total": len(cards),
                             "route": route, "concurrency": conc})

    async def one(card):
        nonlocal done, approved, threeds, declined, errors, exhausted
        async with sem:
            if STOP_FLAGS.get(job_id) or exhausted:
                return
            if not db.try_deduct(user_id, 1, "check", f"{job_id}:{card[:12]}"):
                exhausted = True
                emit(user_id, "status", {"job_id": job_id, "state": "insufficient"})
                return
            try:
                res = await asyncio.wait_for(mod.check(card, pool, extra), timeout=300)
            except Exception as e:
                res = {"status": "ERROR", "response": f"{type(e).__name__}: {e}"}

            status = res.get("status", "ERROR")
            if status not in billable:
                db.credit(user_id, 1, "refund", f"{job_id}:{card[:12]}")

            async with lock:
                done += 1
                if status == "APPROVED":
                    approved += 1
                elif status == "3DS":
                    threeds += 1
                elif status == "DECLINED":
                    declined += 1
                else:
                    errors += 1

            with db.connect() as c:
                c.execute("INSERT INTO job_results(job_id,card,status,response,proxy,site,ts)"
                          " VALUES(?,?,?,?,?,?,?)",
                          (job_id, card, status, (res.get("response") or "")[:240],
                           res.get("proxy") or "-", res.get("site") or "-", db.now()))
                c.execute("UPDATE jobs SET done=?,approved=?,threeds=?,declined=?,errors=?"
                          " WHERE id=?", (done, approved, threeds, declined, errors, job_id))

            emit(user_id, "result", {"job_id": job_id, "card": card, "status": status,
                                     "response": (res.get("response") or "")[:160],
                                     "proxy": res.get("proxy") or "-",
                                     "site": res.get("site") or "-"})
            emit(user_id, "stats", {"job_id": job_id, "done": done, "total": len(cards),
                                    "approved": approved, "threeds": threeds,
                                    "declined": declined, "errors": errors,
                                    "credits": db.balance(user_id)})

    try:
        await asyncio.gather(*(one(c) for c in cards))
    finally:
        state = "stopped" if STOP_FLAGS.get(job_id) else "completed"
        with db.connect() as c:
            c.execute("UPDATE jobs SET status=?,ended_at=? WHERE id=?", (state, db.now(), job_id))
        emit(user_id, "status", {"job_id": job_id, "state": state})
        emit(user_id, "balance", {"credits": db.balance(user_id)})
        STOP_FLAGS.pop(job_id, None)
        JOB_TASKS.pop(job_id, None)


@app.get("/api/jobs/{job_id}")
def job_detail(job_id: str, user=Depends(security.current_user)):
    with db.connect() as c:
        j = c.execute("SELECT * FROM jobs WHERE id=? AND user_id=?", (job_id, user["id"])).fetchone()
        if not j:
            raise HTTPException(404, "job not found")
        rows = c.execute("SELECT card,status,response,proxy,site,ts FROM job_results"
                         " WHERE job_id=? ORDER BY id", (job_id,)).fetchall()
    return {"job": dict(j), "results": [dict(r) for r in rows]}


@app.get("/api/stats")
def stats(user=Depends(security.current_user)):
    with db.connect() as c:
        agg = c.execute("SELECT COALESCE(SUM(approved),0) a, COALESCE(SUM(threeds),0) t,"
                        " COALESCE(SUM(declined),0) d, COALESCE(SUM(errors),0) e,"
                        " COALESCE(SUM(done),0) c FROM jobs WHERE user_id=?",
                        (user["id"],)).fetchone()
    return {"approved": agg["a"], "threeds": agg["t"], "declined": agg["d"],
            "errors": agg["e"], "checked": agg["c"], "credits": db.balance(user["id"])}


@app.post("/api/admin/tokens")
def gen_token(body: GenToken, admin=Depends(security.admin_user)):
    if body.package not in config.PACKAGES:
        raise HTTPException(400, "unsupported package")
    tok = tokens.generate(body.package, admin["id"], body.config)
    db.audit(admin["id"], "token_generate", f"{tok}")
    return {"token": tok, "credits": body.package}


@app.get("/api/admin/tokens")
def list_tokens(q: str = "", status: str = "", admin=Depends(security.admin_user)):
    sql = "SELECT t.*, u.username FROM tokens t LEFT JOIN users u ON u.id=t.bound_user WHERE 1=1"
    args = []
    if q:
        sql += " AND (t.token LIKE ? OR u.username LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    if status:
        sql += " AND t.status=?"
        args.append(status)
    sql += " ORDER BY t.created_at DESC LIMIT 500"
    with db.connect() as c:
        rows = c.execute(sql, args).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/tokens/{tok}/revoke")
def revoke(tok: str, admin=Depends(security.admin_user)):
    with db.connect() as c:
        if not c.execute("SELECT 1 FROM tokens WHERE token=?", (tok,)).fetchone():
            raise HTTPException(404, "token not found")
        c.execute("UPDATE tokens SET status='REVOKED' WHERE token=?", (tok,))
    db.audit(admin["id"], "token_revoke", tok)
    return {"ok": True}


@app.get("/api/admin/users")
def list_users(admin=Depends(security.admin_user)):
    with db.connect() as c:
        rows = c.execute("SELECT id,username,role,credits,created_at FROM users ORDER BY id").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/credits")
def adjust(body: Adjust, admin=Depends(security.admin_user)):
    bal = db.credit(body.user_id, body.amount, "admin_adjust", body.note)
    db.audit(admin["id"], "credit_adjust", f"user={body.user_id} {body.amount:+d}")
    emit(body.user_id, "balance", {"credits": bal})
    return {"ok": True, "credits": bal}


@app.get("/api/admin/audit")
def audit_log(admin=Depends(security.admin_user)):
    with db.connect() as c:
        rows = c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 300").fetchall()
    return [dict(r) for r in rows]


FRONT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend")
if os.path.isdir(FRONT):
    app.mount("/assets", StaticFiles(directory=FRONT), name="assets")

    @app.get("/")
    def index():
        return FileResponse(os.path.join(FRONT, "index.html"))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=config.HOST, port=config.PORT)